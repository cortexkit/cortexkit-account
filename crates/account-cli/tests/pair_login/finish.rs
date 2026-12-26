use super::*;
use sha2::{Digest, Sha256};
use std::process::Output;

const CASES: &str = include_str!("../fixtures/login-finish-v1/cases.json");
const DUE: &str = "1800000000000";
/// A clock before `DUE`, for the programs that read whether that time has passed.
const BEFORE_DUE: &str = "1790000000000";

pub(super) fn assert_sample(name: &str, output: Output) {
    let rows: Vec<Value> = serde_json::from_str(CASES).unwrap();
    let sample = rows.iter().find(|row| row["name"] == name).unwrap();
    assert_eq!(
        output.stdout,
        s(sample, "line").as_bytes(),
        "{name}: {:?}",
        output
    );
    assert_eq!(
        output.status.code(),
        Some(sample["exit_code"].as_i64().unwrap() as i32)
    );
    assert!(output.stderr.is_empty(), "{name}: {:?}", output);
}

pub(super) fn quiet(replay: &PairReplay, server: &StandIn, script: Vec<Value>) -> Command {
    fs::write(replay.script_path(), json!(script).to_string()).unwrap();
    let mut command = replay.cli(&server.base);
    command
        .args(["login", "--finish"])
        .stdin(Stdio::null())
        .env("CK_BIN", &replay.ck)
        .env(
            "CK_ACCOUNT_TEST_BROWSER_LOG",
            replay.run._dir.path().join("browser-opened"),
        )
        .env("CK_ACCOUNT_TEST_NOW_MS", BEFORE_DUE);
    command
}

pub(super) fn run_quiet(replay: &PairReplay, server: &StandIn, script: Vec<Value>, sample: &str) {
    let log = replay.run._dir.path().join("callosum-called");
    let expected_calls = script.len();
    let before = fs::read_to_string(&log).unwrap_or_default().lines().count();
    assert_sample(sample, quiet(replay, server, script).output().unwrap());
    replay.finish_script();
    assert_eq!(
        fs::read_to_string(log).unwrap_or_default().lines().count() - before,
        expected_calls
    );
    assert!(!replay.run._dir.path().join("browser-opened").exists());
}

fn save_registration(replay: &PairReplay, server: &StandIn) -> PairRegistration {
    let request = body(replay.replay.case("pair challenge"), "request");
    enrollment_state::save_registration(
        &replay.run.registration,
        PairRegistration {
            write_id: String::new(),
            saved_at_ms: machine::now_ms(),
            rendezvous_origin: server.base.clone(),
            service_origin: server.base.clone(),
            account: ACCOUNT.into(),
            challenge_id: s(&replay.challenge(), "challenge_id").into(),
            machine_ed25519_pubkey_hex: s(&request, "machine_ed25519_pubkey_hex").into(),
            x25519_pubkey_hex: s(&request, "x25519_pubkey_hex").into(),
            ed25519_pubkey_hex: s(&request, "ed25519_pubkey_hex").into(),
            body: Zeroizing::new(body(replay.replay.case("pair"), "request").to_string()),
        },
    )
    .unwrap()
}

#[test]
fn finish_never_starts_or_resends_a_request_and_prints_exactly_one_line() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    run_quiet(&replay, &server, vec![], "none");
    assert_sample(
        "status_none",
        replay
            .cli(&server.base)
            .args(["status", "--json"])
            .output()
            .unwrap(),
    );
    save_registration(&replay, &server);
    let original = fs::read(&replay.run.registration).unwrap();
    run_quiet(&replay, &server, vec![], "none");
    assert_eq!(fs::read(&replay.run.registration).unwrap(), original);
    assert!(!replay.run.paths.enrollment.exists());
    assert!(!replay.run.paths.machine.exists());
    server.finish();
}

#[test]
fn finish_reports_busy_under_the_login_lock() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    replay.store_pending(&server.base);
    let _guard = enrollment_state::TransitionLock::acquire(&replay.run.paths.enrollment).unwrap();
    run_quiet(&replay, &server, vec![], "busy");
    server.finish();
}

#[test]
fn finish_keeps_cancelled_enrollment_and_status_reports_it() {
    let replay = PairReplay::new();
    let mut view = replay.registered()["enrollment"].clone();
    view["state"] = json!("cancelled");
    let server = StandIn::new(vec![replay.poll(view.clone()), replay.poll(view)]);
    replay.store_pending(&server.base);
    let path = &replay.run.paths.enrollment;
    let original = fs::read(path).unwrap();
    let machine = fs::read(&replay.run.paths.machine).unwrap();
    run_quiet(&replay, &server, vec![], "cancelled");
    assert_eq!(fs::read(path).unwrap(), original);
    assert_eq!(fs::read(&replay.run.paths.machine).unwrap(), machine);
    assert_sample(
        "status_cancelled",
        replay
            .cli(&server.base)
            .args(["status", "--json"])
            .output()
            .unwrap(),
    );
    server.finish();
}

pub(super) fn status_json(replay: &PairReplay, server: &StandIn, sample: &str) {
    let mut command = replay.cli(&server.base);
    assert_sample(sample, command.args(["status", "--json"]).output().unwrap());
}

#[test]
fn status_is_one_object_after_a_request_ended_or_got_no_answer() {
    use super::start_again::{after_the_challenge_expired, repeat, save_lost_request};
    let replay = PairReplay::new();
    let mut view = replay.registered()["enrollment"].clone();
    view["state"] = json!("cancelled");
    let server = StandIn::new(vec![replay.poll(view)]);
    replay.store_pending(&server.base);
    let script = vec![replay.adopt(), replay.status("pending")];
    let login = replay.command(&server.base, script, None).output().unwrap();
    assert_eq!(login.status.code(), Some(3));
    assert!(replay.run.paths.machine.exists());
    status_json(&replay, &server, "status_none");
    server.finish();

    let replay = PairReplay::new();
    let server = StandIn::new(vec![
        repeat().refusal(409, "account_deletion_pending"),
        Step::new("POST", "/v1/machine/keys/recover/challenge", Value::Null)
            .refusal(404, "enrollment_not_found"),
    ]);
    save_lost_request(&replay, &server.base, after_the_challenge_expired());
    status_json(&replay, &server, "status_unknown");
    let login = replay.command(&server.base, vec![], None).output().unwrap();
    assert_eq!(login.status.code(), Some(6));
    // The deletion says nothing about the request, which got no answer before.
    status_json(&replay, &server, "status_unknown");
    let day = enrollment_state::PAIR_RETRY_WINDOW_MS;
    save_lost_request(&replay, &server.base, machine::now_ms() - day);
    status_json(&replay, &server, "status_none");

    // The reply to a request for the account key alone was lost.
    fs::remove_file(&replay.run.registration).unwrap();
    let mut machine = Machine::load(&replay.run.paths.machine).unwrap();
    machine.enrollment_jti = Some("01ARZ3NDEKTSV4RRFFQ69G5FA1".into());
    machine.save(&replay.run.paths.machine).unwrap();
    status_json(&replay, &server, "status_unknown");
    // The account never got that request, so it isn't unfinished any more, and the second run
    // has nothing to ask for.
    for _ in 0..2 {
        let resumed = replay
            .command(&server.base, vec![], None)
            .arg("--resume")
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&resumed.stdout).contains("nothing_to_resume"));
        status_json(&replay, &server, "status_none");
    }
    server.finish();
}

/// The person was signing in when the account was deleted. Only the service's own word lets
/// `forget` clear the request, and then this computer can join another account.
#[test]
fn a_request_of_a_deleted_account_can_be_forgotten() {
    let replay = PairReplay::new();
    let deleted = || replay.pending_poll().refusal(403, "account_deleted");
    let start = Step::new("POST", "/v1/machine/enroll/start", Value::Null)
        .refusal(503, "authentication_unavailable");
    let server = StandIn::new(vec![
        deleted(),
        deleted().disconnect(),
        replay.pending_poll(),
        deleted(),
        start,
    ]);
    replay.store_pending(&server.base);
    let path = &replay.run.paths.enrollment;

    let status = replay
        .cli(&server.base)
        .args(["status", "--json"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status.status.code(), Some(5));
    assert_eq!(report["signed_in"], false);
    assert_eq!(report["error"]["code"], "account_deleted");
    assert_eq!(report["error"]["message"], asked_to_join_a_deleted_one());
    assert!(report.get("joining").is_none());

    for answer in ["none", "the account is there"] {
        let output = forget(&replay, &server, vec![]);
        assert_eq!(output.status.code(), Some(7), "{answer}: {output:?}");
        assert!(path.exists() && replay.run.paths.machine.exists());
    }
    let output = forget(
        &replay,
        &server,
        vec![replay.status("pending"), replay.cancel_own()],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(!path.exists() && !replay.run.paths.machine.exists());
    assert_eq!(super::start_again::vault_keys(&replay), json!([]));

    let script = vec![replay.material(&server.base), cancel()];
    let mut login = replay.command(&server.base, script, Some(ACCOUNT));
    let output = login.output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    replay.finish_script();
    server.finish();
}

/// What a person reads about the request of a deleted account.
pub(super) fn asked_to_join_a_deleted_one() -> String {
    machine::Error::RequestAccountGone(deletion::TerminalRefusal::Deleted).to_string()
}

/// The run in the background only tells of the end. The next login clears the request.
#[test]
fn finish_reports_a_request_of_a_deleted_account_as_over() {
    let replay = PairReplay::new();
    let poll = replay.pending_poll().refusal(403, "account_deleted");
    let server = StandIn::new(vec![poll]);
    replay.store_pending(&server.base);
    run_quiet(&replay, &server, vec![], "cancelled");
    assert!(replay.run.paths.enrollment.exists());
    server.finish();
}

/// Runs `forget` with a typed confirmation and Connected Devices following `script`.
pub(super) fn forget(replay: &PairReplay, server: &StandIn, script: Vec<Value>) -> Output {
    fs::write(replay.script_path(), json!(script).to_string()).unwrap();
    let mut child = replay
        .cli(&server.base)
        .arg("forget")
        .env("CK_BIN", &replay.ck)
        .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A run that refuses early may not read this.
    let _ = child.stdin.take().unwrap().write_all(b"forget\n");
    let output = finished(child);
    replay.finish_script();
    output
}

/// Connected Devices can have started another join since. Clearing the deleted account must
/// not stop that one, nor one that doesn't say which it is. The person then reads how to end it.
#[test]
fn forget_stops_only_the_join_of_the_deleted_account() {
    let replay = PairReplay::new();
    let foreign = |id: Value, account: &str| {
        step(
            "status",
            Value::Null,
            json!({"state": "pending", "enrollment_id": id, "account": account}),
        )
    };
    let own = replay.registered()["enrollment"]["enrollment_id"].clone();
    let refused = |detail: Value| {
        let mut answer = join_error("status", Value::Null, 3, "fed_join_refused", "over");
        answer["reply"]["error"]["detail"] = detail;
        answer
    };
    let another = "01K00000000000000000000F99";
    for (status, stopped, left) in [
        (replay.status("pending"), true, false),
        (refused(json!({"enrollment_id": own})), true, false),
        (
            step("status", Value::Null, json!({"state": "none"})),
            false,
            false,
        ),
        (replay.status("active"), false, false),
        (
            foreign(json!("01K00000000000000000000F98"), ACCOUNT),
            false,
            true,
        ),
        (foreign(own.clone(), another), false, true),
        (
            step("status", Value::Null, json!({"state": "pending"})),
            false,
            true,
        ),
        (refused(json!({"reason": "ended"})), false, true),
        (
            refused(json!({"enrollment_id": own, "account_id": another})),
            false,
            true,
        ),
        (
            join_error("status", Value::Null, 4, "not_running", "not running"),
            false,
            true,
        ),
    ] {
        let replay = PairReplay::new();
        let server = StandIn::new(vec![replay.pending_poll().refusal(403, "account_deleted")]);
        replay.store_pending(&server.base);
        let active = status["reply"]["state"] == "active";
        let mut script = vec![status];
        if stopped {
            script.push(replay.cancel_own());
        }
        let output = forget(&replay, &server, script);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(!replay.run.paths.enrollment.exists());
        let shown = String::from_utf8_lossy(&output.stdout);
        assert_eq!(shown.contains("`ck callosum join cancel`"), left, "{shown}");
        // The question can finish an approved join. Then Connected Devices is signed in, and
        // the person reads how to sign it out.
        let finished = "has finished joining with this request. To sign it out, run `ck callosum devices remove this-computer`.";
        assert_eq!(shown.contains(finished), active, "{shown}");
        server.finish();
    }
}

/// The request itself gives no proof, but the account key of this computer was collected
/// already, or asked for without an answer, and can give it. Only the service's own word for the
/// deletion counts: a key that it doesn't know proves nothing.
#[test]
fn an_account_key_that_was_asked_for_proves_the_deletion_too() {
    for (answered, status, code) in [
        (true, 403, "account_deleted"),
        (false, 403, "account_deleted"),
        (false, 401, "machine_not_found"),
    ] {
        let replay = PairReplay::new();
        let server = StandIn::new(vec![
            replay.pending_poll().refusal(403, "account_not_active"),
            Step::new("POST", "/v1/machine/token/challenge", Value::Null).refusal(status, code),
        ]);
        replay.store_pending(&server.base);
        collected(&replay);
        if !answered {
            let path = &replay.run.paths.enrollment;
            let mut pending = enrollment_state::load(path).unwrap().unwrap();
            let pair = pending.pair.as_mut().unwrap();
            pair.collected_key_id = None;
            pair.collect_sent = true;
            enrollment_state::save(path, &pending).unwrap();
        }
        let deleted = code == "account_deleted";
        let script = if deleted {
            vec![replay.status("pending"), replay.cancel_own()]
        } else {
            vec![]
        };
        let output = forget(&replay, &server, script);
        let exit = if deleted { 0 } else { 7 };
        assert_eq!(output.status.code(), Some(exit), "{output:?}");
        assert_eq!(replay.run.paths.enrollment.exists(), !deleted);
        assert_eq!(replay.run.paths.machine.exists(), !deleted);
        server.finish();
    }
}

/// The account accepts the key that this pair collects.
pub(super) fn key_works(replay: &PairReplay) -> [Step; 2] {
    let view = replay.active_view();
    super::account_key::key_works(view["machine"]["key_id"].as_str().unwrap())
}

/// A run that ended after it collected the account key and before Connected Devices was done.
pub(super) fn collected(replay: &PairReplay) -> String {
    let path = &replay.run.paths.enrollment;
    let mut pending = enrollment_state::load(path).unwrap().unwrap();
    let key_id = pending.target_machine_key_id.clone().unwrap();
    let pair = pending.pair.as_mut().unwrap();
    pair.handoff = None;
    pair.collected_key_id = Some(key_id.clone());
    enrollment_state::save(path, &pending).unwrap();
    key_id
}

#[test]
fn finish_reads_waiting_once_and_omits_times_for_permanent_holds() {
    for (hold, sample, status) in [
        (Value::Null, "waiting", "status_waiting"),
        (json!("coverage_incomplete"), "waiting", "status_waiting"),
        (
            json!("security_email_unavailable"),
            "waiting_held",
            "status_waiting_held",
        ),
        (
            json!("recipient_unusable"),
            "waiting_held",
            "status_waiting_held",
        ),
    ] {
        let replay = PairReplay::new();
        let mut view = replay.registered()["enrollment"].clone();
        view["activate_after_ms"] = json!(DUE);
        view["automatic_hold"] = hold;
        let server = StandIn::new(vec![replay.poll(view.clone()), replay.poll(view)]);
        replay.store_pending(&server.base);
        run_quiet(&replay, &server, vec![], sample);
        assert_sample(
            status,
            replay
                .cli(&server.base)
                .args(["status", "--json"])
                .env("CK_ACCOUNT_TEST_NOW_MS", BEFORE_DUE)
                .output()
                .unwrap(),
        );
        server.finish();
    }
}

#[test]
fn finish_separates_service_transport_failure_from_refusal() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![
        replay.pending_poll().disconnect(),
        replay.pending_poll().refusal(403, "test_service_code"),
        replay
            .pending_poll()
            .refusal(429, "rate_limited")
            .header("Retry-After", "37"),
        replay.pending_poll().disconnect(),
    ]);
    replay.store_pending(&server.base);
    run_quiet(&replay, &server, vec![], "unreachable");
    run_quiet(&replay, &server, vec![], "failed");
    // The pause that a rate limit asks for is not printed: programs run `login --finish`,
    // and no person sees its output.
    run_quiet(&replay, &server, vec![], "failed");
    assert_sample(
        "status_unknown",
        replay
            .cli(&server.base)
            .args(["status", "--json"])
            .output()
            .unwrap(),
    );
    assert!(replay.run.paths.enrollment.exists());
    server.finish();
}

#[test]
fn finish_bounds_a_service_status_that_does_not_answer() {
    let replay = PairReplay::new();
    let (release, stalled) = mpsc::channel();
    let server = StandIn::new(vec![replay
        .pending_poll()
        .expect(move |_| {
            // The connection stays open until the caller has given up. The wait is shorter
            // than the 30 seconds of the HTTP client, which would hide a missing limit.
            stalled
                .recv_timeout(Duration::from_secs(15))
                .expect("the caller waits without a limit");
        })
        .disconnect()]);
    replay.store_pending(&server.base);
    let output =
        output_of(quiet(&replay, &server, vec![]).env("CK_ACCOUNT_TEST_FINISH_TIMEOUT_MS", "1500"));
    release.send(()).expect("the server let go first");
    assert_sample("unreachable", output);
    assert!(replay.run.paths.enrollment.exists());
    server.finish();
}

#[test]
fn finish_is_hidden_and_rejects_interactive_login_options() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    let output = replay
        .cli(&server.base)
        .args(["login", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("--finish"));
    for args in [
        vec!["--pair"],
        vec!["--json"],
        vec!["--account", ACCOUNT],
        vec!["--method", "github"],
    ] {
        let output = replay
            .cli(&server.base)
            .args(["login", "--finish"])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
    server.finish();
}

#[test]
fn finish_installs_both_halves_and_retires_only_the_matching_registration() {
    let replay = PairReplay::new();
    let [poll, proof, collect] = replay.collect_steps();
    let mut waiting = replay.registered()["enrollment"].clone();
    waiting["activate_after_ms"] = json!(DUE);
    let server = StandIn::new(vec![replay.poll(waiting), poll, proof, collect]);
    replay.store_pending(&server.base);
    let journal = save_registration(&replay, &server);
    let path = &replay.run.paths.enrollment;
    let mut pending = enrollment_state::load(path).unwrap().unwrap();
    pending.pair.as_mut().unwrap().registration_id = Some(journal.write_id);
    enrollment_state::save(path, &pending).unwrap();
    run_quiet(&replay, &server, vec![], "waiting");
    assert!(
        replay.run.registration.exists(),
        "waiting must not retire the journal"
    );
    run_quiet(
        &replay,
        &server,
        vec![replay.adopt(), replay.status("active")],
        "finished",
    );
    assert!(!path.exists());
    assert!(!replay.run.registration.exists());
    assert_eq!(
        Machine::load(&replay.run.paths.machine).unwrap().key_id,
        pending.target_machine_key_id
    );
    server.finish();
}

#[test]
fn finish_does_not_remove_an_unmatched_registration() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![replay.poll(replay.active_view())]);
    replay.store_pending(&server.base);
    save_registration(&replay, &server);
    let original = fs::read(&replay.run.registration).unwrap();
    let output = quiet(&replay, &server, vec![]).output().unwrap();
    assert_eq!(
        output.stdout,
        b"{\"state\":\"failed\",\"code\":\"identity_mismatch\"}\n"
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    assert_eq!(fs::read(&replay.run.registration).unwrap(), original);
    assert!(replay.run.paths.enrollment.exists());
    server.finish();
}

#[test]
fn finish_resumes_after_the_collect_reply_is_lost_before_saving() {
    let replay = PairReplay::new();
    let [poll, proof, collect] = replay.collect_steps();
    let mut steps = vec![poll, proof, collect.disconnect()];
    steps.extend(replay.collect_steps());
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    run_quiet(&replay, &server, vec![replay.adopt()], "unfinished");
    let pending = enrollment_state::load(&replay.run.paths.enrollment)
        .unwrap()
        .unwrap();
    let pair = pending.pair.unwrap();
    assert!(pair.handoff.is_none());
    assert!(pair.collected_key_id.is_none());
    run_quiet(&replay, &server, vec![replay.status("active")], "finished");
    assert!(!replay.run.paths.enrollment.exists());
    server.finish();
}

#[test]
fn finish_retries_handoff_after_connected_devices_saves_but_does_not_reply() {
    let replay = PairReplay::new();
    let mut steps = vec![replay.poll(replay.active_view())];
    steps.extend(replay.collect_steps());
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    let mut hangs = replay.adopt();
    hangs["no_reply"] = json!(true);
    let output = output_of(
        quiet(&replay, &server, vec![hangs]).env("CK_ACCOUNT_TEST_FINISH_TIMEOUT_MS", "1500"),
    );
    assert_sample("unfinished", output);
    replay.finish_script();
    let mark = replay.run._dir.path().join("waited-without-a-limit");
    assert!(!mark.exists(), "the helper outlived the time for finishing");
    let path = &replay.run.paths.enrollment;
    let pending = enrollment_state::load(path).unwrap().unwrap().pair.unwrap();
    assert!(pending.handoff.is_some());
    assert!(pending.collected_key_id.is_none());
    let mut already_saved = replay.adopt();
    already_saved["reply"]["already_saved"] = json!(true);
    run_quiet(
        &replay,
        &server,
        vec![already_saved, replay.status("active")],
        "finished",
    );
    assert!(!path.exists());
    server.finish();
}

#[test]
fn finish_waits_for_connected_devices_and_resumes_from_the_saved_collect() {
    let replay = PairReplay::new();
    let mut steps = replay.collect_steps().into_iter().collect::<Vec<_>>();
    for _ in 0..3 {
        steps.push(replay.poll(replay.active_view()));
    }
    steps.extend(key_works(&replay));
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    // This run has all the time that it needs for the collection. It ends by itself, because
    // the next look at Connected Devices would come too late.
    let script = vec![replay.adopt(), replay.status("pending")];
    run_quiet(&replay, &server, script, "unfinished");
    // So little is left to do before the step that hangs that the short limit is enough for it.
    let mut hangs = replay.status("active");
    hangs["no_reply"] = json!(true);
    let output = output_of(
        quiet(&replay, &server, vec![hangs]).env("CK_ACCOUNT_TEST_FINISH_TIMEOUT_MS", "1500"),
    );
    assert_sample("unfinished", output);
    replay.finish_script();
    let mark = replay.run._dir.path().join("waited-without-a-limit");
    assert!(!mark.exists(), "the helper outlived the time for finishing");

    let path = &replay.run.paths.enrollment;
    let pending = enrollment_state::load(path).unwrap().unwrap();
    let collected = pending.pair.unwrap().collected_key_id.unwrap();
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert!(
        machine.key_id.is_none(),
        "do not publish a machine without both halves"
    );
    assert_sample(
        "status_approved",
        replay
            .cli(&server.base)
            .args(["status", "--json"])
            .output()
            .unwrap(),
    );
    run_quiet(&replay, &server, vec![replay.status("active")], "finished");
    assert_eq!(
        Machine::load(&replay.run.paths.machine)
            .unwrap()
            .key_id
            .as_deref(),
        Some(collected.as_str())
    );
    assert!(!path.exists());

    server.finish();
}

fn activation_pending(replay: &PairReplay, seconds: &str) -> Step {
    let case = replay.replay.case("after approval: machine collect");
    Step::new("POST", s(&case["request"], "path"), Value::Null)
        .refusal(503, "activation_pending")
        .header("Retry-After", seconds)
}

/// A quick answer that asks for a longer pause than this run has left ends the run at once.
/// The next run goes on from what was saved.
#[test]
fn finish_never_begins_a_pause_that_it_cannot_end() {
    for reason in ["still pending", "not running", "still installing"] {
        let replay = PairReplay::new();
        let [poll, proof, collect] = replay.collect_steps();
        let active = replay.status("active");
        let (steps, first, second, collected) = match reason {
            "still pending" => (
                [poll, proof, collect, replay.poll(replay.active_view())]
                    .into_iter()
                    .chain(key_works(&replay))
                    .collect(),
                vec![replay.adopt(), replay.status("pending")],
                vec![active],
                true,
            ),
            "not running" => (
                vec![replay.poll(replay.active_view()), poll, proof, collect],
                vec![join_error(
                    "adopt",
                    replay.handoff(),
                    4,
                    "not_running",
                    "not running",
                )],
                vec![replay.adopt(), active],
                false,
            ),
            _ => {
                let mut steps = vec![poll, proof, activation_pending(&replay, "600")];
                steps.extend(replay.collect_steps());
                (steps, vec![replay.adopt()], vec![active], false)
            }
        };
        let server = StandIn::new(steps);
        replay.store_pending(&server.base);
        let waits = replay.run._dir.path().join("waits");
        let output = quiet(&replay, &server, first)
            .env("CK_ACCOUNT_TEST_WAIT_LOG", &waits)
            .env("CK_ACCOUNT_TEST_FINISH_TIMEOUT_MS", "10000")
            .output()
            .unwrap();
        assert_sample("unfinished", output);
        replay.finish_script();
        assert!(!waits.exists(), "{reason}: began to wait");
        let path = &replay.run.paths.enrollment;
        let pair = enrollment_state::load(path).unwrap().unwrap().pair.unwrap();
        assert_eq!(pair.collected_key_id.is_some(), collected, "{reason}");
        run_quiet(&replay, &server, second, "finished");
        assert!(!path.exists());
        server.finish();
    }
}

#[test]
fn finish_takes_a_short_pause_that_the_service_asks_for() {
    let replay = PairReplay::new();
    let [poll, proof, _] = replay.collect_steps();
    let [_, second_proof, collect] = replay.collect_steps();
    let pending = activation_pending(&replay, "5");
    let server = StandIn::new(vec![poll, proof, pending, second_proof, collect]);
    replay.store_pending(&server.base);
    let waits = replay.run._dir.path().join("waits");
    let script = vec![replay.adopt(), replay.status("active")];
    let output = quiet(&replay, &server, script)
        .env("CK_ACCOUNT_TEST_WAIT_LOG", &waits)
        .output()
        .unwrap();
    assert_sample("finished", output);
    replay.finish_script();
    assert_eq!(fs::read_to_string(waits).unwrap(), "5\n");
    server.finish();
}

#[test]
fn finish_recovers_when_machine_was_saved_but_enrollment_was_not_cleared() {
    let replay = PairReplay::new();
    let mut steps = vec![replay.poll(replay.active_view())];
    steps.extend(key_works(&replay));
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    let path = &replay.run.paths.enrollment;
    let mut pending = enrollment_state::load(path).unwrap().unwrap();
    let pair = pending.pair.as_mut().unwrap();
    pair.handoff = None;
    pair.collected_key_id
        .clone_from(&pending.target_machine_key_id);
    enrollment_state::save(path, &pending).unwrap();
    let mut machine = Machine::load(&replay.run.paths.machine).unwrap();
    machine.key_id.clone_from(&pending.target_machine_key_id);
    machine.save(&replay.run.paths.machine).unwrap();
    run_quiet(&replay, &server, vec![replay.status("active")], "finished");
    assert!(!path.exists());
    server.finish();
}

#[test]
fn pair_device_list_still_refuses_with_the_status_sentence() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![replay.poll(replay.active_view())]);
    replay.store_pending(&server.base);
    let output = replay
        .cli(&server.base)
        .args(["devices", "list"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains(
        "This computer was added to your account. It finishes by itself in a few minutes, or at once with `ck account login --pair`."
    ));
    server.finish();
}

#[test]
fn finish_samples_pin_the_json_and_its_readme() {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/login-finish-v1");
    let checksums = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    let mut pinned = Vec::new();
    for line in checksums.lines() {
        let (expected, path) = line.split_once("  ").unwrap();
        assert_eq!(
            expected,
            hex(&Sha256::digest(fs::read(dir.join(path)).unwrap()))
        );
        pinned.push(path);
    }
    assert_eq!(pinned, ["README.md", "cases.json", "resume.json"]);
}
