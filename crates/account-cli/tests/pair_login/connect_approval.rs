//! Local approval of the Connected Devices half, with a separate vault and account server.

use super::*;
use ed25519_dalek::{Signature, VerifyingKey};

const VERSION: &str = "ck-auth 0.11.0 (b0a7)";
const X25519: &str = "0900000000000000000000000000000000000000000000000000000000000000";
const FINGERPRINT: &str = "e225c1b322d23832d863e3fe92e374623429e08911e7dde40daae973ee5f9a70";
const CODE: &str = "8018-3751-6850";
const WAITING: &str = "Approve this computer on another device of yours.";
const QUESTION: &str = "This computer is in your account already, so you can connect it right here.\n  Code: 8018-3751-6850\nThe Credential Vault now asks you to verify it's you. Its question shows the same code.\n";
const ALLOWED: &str = "Allowed. Connected Devices connects now.";
const UNCONFIRMED: &str =
    "The account's answer didn't arrive, so this checks by itself whether it was allowed.";
const MISMATCH: &str = "The request that waits in your account doesn't match the one of this computer, so nothing was allowed here.";
const DECLINED: &str = "You didn't allow it here, so the request stays open.";
const UNAVAILABLE: &str = "The Credential Vault couldn't confirm here that it's you, so nothing was allowed. To try again, press Ctrl-C and run the command once more, or allow it on another device.";

fn vault(replay: &PairReplay, version: &str, exit: Option<i32>) {
    platform::native_vault(
        replay.run._dir.path(),
        json!({
            "mode": "pair-login",
            "seed": replay.replay.computer()["machine_ed25519_seed_hex"],
            "version": version,
            "approval_exit": exit,
            "approval_stderr": if exit == Some(4) {
                "error: Locked. Enter the vault's password with `ck auth unlock`."
            } else {
                "private vault diagnostic"
            },
        }),
    );
}

fn approval_payloads(replay: &PairReplay) -> String {
    fs::read_to_string(replay.run._dir.path().join("approval-payloads")).unwrap_or_default()
}

fn version_probed(replay: &PairReplay) -> bool {
    replay.run._dir.path().join("vault-version-calls").exists()
}

fn saved(replay: &PairReplay, code: &str) -> PathBuf {
    let path = request_file(replay);
    let value = json!({"account": ACCOUNT, "enrollment_id": REQUEST, "code": code,
        "activate_after_ms": DUE});
    write_secret_atomic(&path, value.to_string().as_bytes()).unwrap();
    path
}

fn fresh_request(replay: &PairReplay) -> Vec<Value> {
    let mut script = missing(replay);
    let mut enrolled = answer("it_waits_for_approval");
    enrolled["raw_reply"] = json!(s(&enrolled, "raw_reply").replace(REQUEST_CODE, CODE));
    script.push(enrolled);
    script
}

fn poll(name: &str) -> Value {
    let mut poll = answer(name);
    poll["track_waits"] = json!(true);
    poll
}

fn waiting_command(replay: &PairReplay, server: &StandIn, script: Vec<Value>) -> Command {
    let mut command = person(replay, server, script);
    command.args(["--method", "github"]).env(
        "CK_ACCOUNT_TEST_WAIT_LOG",
        replay.run._dir.path().join("waits"),
    );
    command
}

fn target() -> Value {
    let mut view = standin::rendezvous_enrollment(X25519, standin::COMPUTER_PUBLIC);
    view["account"] = json!(ACCOUNT);
    view["enrollment_id"] = json!(REQUEST);
    view["device_name"] = json!("This computer");
    view
}

fn listing(view: Value) -> impl Iterator<Item = Step> {
    key_works(NEW_KEY_ID).into_iter().chain([Step::new(
        "GET",
        "/v1/machine/approvals",
        json!({"cursor": null, "enrollments": [view]}),
    )
    .expect(|request| assert_eq!(request.bearer(), Some(standin::WORKER_JWT)))])
}

fn transcript(version: &str) -> String {
    let (challenge_id, nonce) = (standin::CHALLENGE_ID, standin::NONCE);
    format!("cortexkit-machine-approve|v1|account.cortexkit.io|{ACCOUNT}|0|rendezvous|{REQUEST}|{version}|{X25519}|{FINGERPRINT}|-|-|-|machine|{NEW_KEY_ID}|3|-|{challenge_id}|{nonce}|1800000300000")
}

fn challenge(version: &str) -> Step {
    Step::new(
        "POST",
        format!("/v1/machine/approvals/{REQUEST}/challenge"),
        json!({
            "challenge_id": standin::CHALLENGE_ID,
            "nonce": standin::NONCE,
            "expires_at_ms": "1800000300000",
            "account": ACCOUNT,
            "lifecycle_generation": "0",
            "enrollment_id": REQUEST,
            "enrollment_version": version,
            "action": "approve",
            "target_roster": "rendezvous",
            "target_device_id": X25519,
            "target_approval_fingerprint": FINGERPRINT,
            "ed25519_pubkey_hex": standin::COMPUTER_PUBLIC,
            "x25519_pubkey_hex": X25519,
            "approver_roster": "machine",
            "approver_device_id": NEW_KEY_ID,
            "approver_generation": "3",
            "actor_key_id": "-",
            "predecessor": null,
            "transcript": transcript(version),
        }),
    )
    .expect(|request| {
        assert_eq!(request.bearer(), Some(standin::WORKER_JWT));
        assert_eq!(
            request.body(),
            &json!({"action": "approve", "target_roster": "rendezvous",
            "target_approval_fingerprint": FINGERPRINT, "enrollment_version": "2"})
        );
    })
}

fn submit(replay: &PairReplay) -> Step {
    let mut active = target();
    active["state"] = json!("active");
    active["state_version"] = json!("3");
    active["automatic_hold"] = Value::Null;
    let script_path = replay.script_path();
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    Step::new(
        "POST",
        format!("/v1/machine/approvals/{REQUEST}/approve"),
        json!({"enrollment": active}),
    )
    .expect(move |request| {
        assert_eq!(request.bearer(), Some(standin::WORKER_JWT));
        standin::exactly(request.body(), &["challenge_id", "signature"]);
        assert_eq!(request.body()["challenge_id"], standin::CHALLENGE_ID);
        let public = machine::unhex(&machine.public_key_hex, 32).unwrap();
        let public = VerifyingKey::from_bytes(&public.try_into().unwrap()).unwrap();
        let signature = machine::unhex(s(request.body(), "signature"), 64).unwrap();
        let signature = Signature::from_slice(&signature).unwrap();
        public
            .verify_strict(transcript("2").as_bytes(), &signature)
            .unwrap();
        // The script still has both of the follow-up polls when the service receives approval.
        let script: Vec<Value> = serde_json::from_slice(&fs::read(&script_path).unwrap()).unwrap();
        assert_eq!(script.len(), 2);
        assert_eq!(script[0]["track_waits"], true);
    })
}

fn assert_wait_order(replay: &PairReplay, counts: &str) {
    let path = replay.run._dir.path().join("wait-counts-at-status");
    assert_eq!(fs::read_to_string(path).unwrap(), counts);
}

fn assert_joined(
    replay: &PairReplay,
    server: StandIn,
    result: (Option<i32>, String, String),
) -> String {
    let (exit, stdout, stderr) = result;
    assert_eq!(exit, Some(0), "{stdout}\n{stderr}");
    assert!(stdout.ends_with(FINAL_WORDS), "{stdout}");
    assert_eq!(stderr, "");
    assert_no_app_secret(&stdout);
    replay.finish_script();
    server.finish();
    stdout
}

fn allowed_run(earlier_request: bool, lost_reply: bool, can_save: bool) {
    let replay = in_the_account();
    // Both the first version that asks and a newer version must be accepted.
    let version = if earlier_request {
        "ck-auth 0.9.0 (b0a7)"
    } else {
        VERSION
    };
    vault(&replay, version, None);
    let mut script = if earlier_request {
        saved(&replay, CODE);
        vec![answer("status_while_it_waits")]
    } else {
        if !can_save {
            // A directory at the destination makes the atomic write fail on any platform.
            fs::create_dir(request_file(&replay)).unwrap();
        }
        fresh_request(&replay)
    };
    script.extend([
        poll("status_while_it_waits"),
        poll("status_after_the_approval"),
    ]);
    let sign_in = (!earlier_request)
        .then(|| sign_in("github", ACCOUNT))
        .into_iter()
        .flatten();
    let submission = submit(&replay);
    let submission = if lost_reply {
        submission.disconnect()
    } else {
        submission
    };
    let server = account_with(
        sign_in
            .chain(listing(target()))
            .chain([challenge("2"), submission]),
    );
    let result = run(&mut waiting_command(&replay, &server, script), "");
    let stdout = assert_joined(&replay, server, result);
    let message = if lost_reply { UNCONFIRMED } else { ALLOWED };
    assert_eq!(stdout.matches(QUESTION).count(), 1, "{stdout}");
    assert!(
        stdout.find(QUESTION).unwrap() < stdout.find(message).unwrap(),
        "{stdout}"
    );
    assert!(!stdout.contains(WAITING), "{stdout}");
    assert!(!stdout.contains("It joins by itself"), "{stdout}");
    assert_eq!(stdout.contains(ONE_MORE), !earlier_request);
    assert!(version_probed(&replay));
    assert_eq!(approval_payloads(&replay), format!("{}\n", transcript("2")));
    assert_wait_order(&replay, "0\n1\n");
    assert_eq!(request_file(&replay).exists(), !can_save);
}

#[test]
fn yes_signs_the_machine_action_challenge_and_connects_without_waiting_instructions() {
    allowed_run(false, false, true);
}

#[test]
fn a_request_from_an_earlier_run_can_be_allowed_on_this_computer() {
    allowed_run(true, false, true);
}

#[test]
fn lost_approval_reply_checks_the_request_without_waiting_instructions() {
    allowed_run(true, true, true);
}

#[test]
fn a_new_request_can_be_allowed_even_if_its_code_could_not_be_saved() {
    allowed_run(false, false, false);
}

fn vault_refuses(exit: i32, expected: &str) {
    let replay = in_the_account();
    vault(&replay, VERSION, Some(exit));
    saved(&replay, CODE);
    let server = account_with(listing(target()).chain([challenge("2")]));
    let script = vec![
        answer("status_while_it_waits"),
        poll("status_while_it_waits"),
        poll("status_after_the_approval"),
    ];
    let result = run(&mut waiting_command(&replay, &server, script), "");
    let stdout = assert_joined(&replay, server, result);
    assert_eq!(stdout.matches(QUESTION).count(), 1, "{stdout}");
    assert!(
        stdout.find(QUESTION).unwrap() < stdout.find(expected).unwrap(),
        "{stdout}"
    );
    assert!(
        stdout.find(expected).unwrap() < stdout.find(WAITING).unwrap(),
        "{stdout}"
    );
    assert!(!stdout.contains(ALLOWED), "{stdout}");
    assert_eq!(approval_payloads(&replay).lines().count(), 1);
    assert_wait_order(&replay, "1\n2\n");
}

#[test]
fn declining_the_vault_question_waits_without_asking_again() {
    vault_refuses(7, DECLINED);
}

#[test]
fn a_vault_that_cannot_ask_leaves_the_request_waiting() {
    vault_refuses(8, UNAVAILABLE);
}

/// The vault's question listened for Ctrl-C itself. The wait after it has to end on Ctrl-C, too.
#[test]
fn ctrl_c_ends_the_wait_after_the_vault_did_not_allow_it() {
    for (exit, expected) in [(7, DECLINED), (8, UNAVAILABLE)] {
        let replay = in_the_account();
        vault(&replay, VERSION, Some(exit));
        let file = saved(&replay, CODE);
        let server = account_with(listing(target()).chain([challenge("2")]));
        let script = vec![answer("status_while_it_waits")];
        let stream = Stream::start(person(&replay, &server, script).args(["--method", "github"]));
        let shown = shown_until(&stream, WITHDRAW);
        assert!(shown.contains(expected), "{shown}");
        interrupt(stream);
        replay.finish_script();
        server.finish();
        assert!(file.exists());
    }
}

fn straight_to_wait(replay: &PairReplay, server: StandIn) -> String {
    let script = vec![
        answer("status_while_it_waits"),
        poll("status_after_the_approval"),
    ];
    let result = run(&mut waiting_command(replay, &server, script), "");
    let stdout = assert_joined(replay, server, result);
    assert!(!stdout.contains(QUESTION), "{stdout}");
    assert!(!stdout.contains(ALLOWED), "{stdout}");
    assert!(approval_payloads(replay).is_empty());
    assert_wait_order(replay, "1\n");
    stdout
}

#[test]
fn old_or_unreadable_vault_versions_never_sign_an_approval() {
    for version in ["ck-auth 0.8.2 (b0a7)", "version unavailable"] {
        let replay = in_the_account();
        vault(&replay, version, None);
        saved(&replay, CODE);
        let stdout = straight_to_wait(&replay, account_with([]));
        assert!(version_probed(&replay));
        assert!(!stdout.contains("It couldn't be allowed here"), "{stdout}");
        assert!(stdout.contains(WAITING), "{stdout}");
    }
}

#[test]
fn a_different_saved_code_never_signs_an_approval() {
    let replay = in_the_account();
    vault(&replay, VERSION, None);
    saved(&replay, "0000-0000-0000");
    let stdout = straight_to_wait(&replay, account_with(listing(target())));
    assert!(
        stdout.find(MISMATCH).unwrap() < stdout.find(WAITING).unwrap(),
        "{stdout}"
    );
}

#[test]
fn only_the_exact_pending_request_in_this_account_can_be_approved() {
    for (field, value) in [
        ("enrollment_id", OTHER_REQUEST),
        ("state", "active"),
        ("account", OTHER_ACCOUNT),
    ] {
        let replay = in_the_account();
        vault(&replay, VERSION, None);
        saved(&replay, CODE);
        let mut view = target();
        view[field] = json!(value);
        if field == "state" {
            view["automatic_hold"] = Value::Null;
        }
        let stdout = straight_to_wait(&replay, account_with(listing(view)));
        assert!(stdout.contains(WAITING), "{stdout}");
        assert_eq!(
            stdout.contains("It couldn't be allowed here:"),
            field == "account",
            "{stdout}"
        );
    }
}

#[test]
fn a_challenge_for_a_changed_enrollment_never_signs_an_approval() {
    let replay = in_the_account();
    vault(&replay, VERSION, None);
    saved(&replay, CODE);
    // The challenge can be signed, but it no longer matches the pending view's version.
    let server = account_with(listing(target()).chain([challenge("3")]));
    let stdout = straight_to_wait(&replay, server);
    assert!(stdout.contains("It couldn't be allowed here: the request changed since it was shown, so nothing was signed."), "{stdout}");
    assert!(stdout.contains(WAITING), "{stdout}");
}

#[test]
fn json_and_no_terminal_never_probe_the_vault_or_approve_the_request() {
    for json in [true, false] {
        let replay = in_the_account();
        vault(&replay, VERSION, None);
        let file = saved(&replay, CODE);
        let server = account_with([]);
        let mut pending = answer("status_while_it_waits");
        pending["with_waiting_date"] = json!(false);
        let mut refusal = answer("it_waits_already");
        refusal["step"] = json!("material");
        refusal["input"] = json!({"machine_key_id": replay.key_id});
        let mut command = person(&replay, &server, vec![pending, refusal]);
        if json {
            command.arg("--json");
        } else {
            command.env_remove("CK_ACCOUNT_TEST_ASSUME_TTY");
        }
        let (exit, stdout, stderr) = run(&mut command, "");
        assert_eq!(exit, Some(3), "{stdout}\n{stderr}");
        assert!(!version_probed(&replay));
        assert!(approval_payloads(&replay).is_empty());
        assert!(file.exists());
        replay.finish_script();
        server.finish();
    }
}

#[test]
fn a_locked_vault_ends_the_run_and_does_not_remove_the_saved_request() {
    for can_save in [true, false] {
        let replay = in_the_account();
        vault(&replay, VERSION, Some(4));
        let path = request_file(&replay);
        if !can_save {
            fs::create_dir(&path).unwrap();
        }
        let server = account_with(
            sign_in("github", ACCOUNT)
                .into_iter()
                .chain(listing(target()))
                .chain([challenge("2")]),
        );
        let mut script = fresh_request(&replay);
        script.push(poll("status_after_the_approval"));
        let (exit, stdout, stderr) = run(&mut waiting_command(&replay, &server, script), "");
        assert_eq!(exit, Some(1), "{stdout}\n{stderr}");
        assert!(stdout.contains(QUESTION), "{stdout}");
        assert!(!stdout.contains(WAITING), "{stdout}");
        assert_eq!(stderr, "ck account: The Credential Vault is locked. Enter its password with `ck auth unlock`.\n");
        assert!(!replay
            .run
            ._dir
            .path()
            .join("wait-counts-at-status")
            .exists());
        server.finish();
        assert_eq!(path.is_file(), can_save);
        if can_save {
            assert_eq!(join_enroll::load(&path).unwrap().code, CODE);
        } else {
            fs::remove_dir(&path).unwrap();
            fs::remove_file(replay.run._dir.path().join("approval-payloads")).unwrap();
            fs::remove_file(replay.run._dir.path().join("vault-version-calls")).unwrap();
            let stdout = straight_to_wait(&replay, account_with([]));
            assert!(stdout.contains("Its code isn't saved here"), "{stdout}");
            assert!(!version_probed(&replay));
        }
    }
}
