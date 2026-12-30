//! `--signed-in`: the app's sign-in adds the account's first computer without a browser.
//! The runs that apps test against are recorded in `fixtures/login-pair-signed-in-v1`, and
//! the service's own recordings in `fixtures/first-computer-v1` are replayed here too.

use super::start_again::{
    assert_joined, join_steps, refused_join, resumed, vault_keys, with_two_keys, SECOND_KEY_ID,
};
use super::*;
use crate::VectorSigner;
use cortexkit_account_cli::{
    client::{refusal_text, ClientError},
    connected_devices::{Material, Proofs},
    device_transcript::{
        pair_machine_transcript, PairApprovalFingerprint, PairChallenge, PairKeys, PairMetadata,
    },
    first_computer::{known_refusal, AppSignIn, FirstError, KNOWN_REFUSALS},
    machine_signer::MachineSigner,
    pair_login::{self, PairError, SignedIn},
};
use ed25519_dalek::{Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{cell::Cell, cell::RefCell, path::Path};

const OTHER_ACCOUNT: &str = "01K00000000000000000000F99";
const INVALID_INPUT: &str = "The sign-in from the app could not be read, so nothing was sent. Update the app and ck account, then start again in the app.";

fn signed_in(mut replay: PairReplay) -> PairReplay {
    replay.app_input = Some(app_line(ACCOUNT, ACCOUNT));
    // The recorded sign-in used GitHub; the app's can be one that computers don't offer.
    replay.view_method = Some("email");
    replay
}

/// The recorded lines of a run, with the stand-in's address for the service's.
fn recorded(name: &str, base: &str) -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/login-pair-signed-in-v1")
        .join(name);
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| {
            serde_json::from_str(&line.replace("https://account.cortexkit.io", base)).unwrap()
        })
        .collect()
}

/// A run that never needs the browser. `script` follows the first `material` step.
fn run(replay: &PairReplay, steps: Vec<Step>, script: Vec<Value>, lines: &str, exit: i32) {
    let server = StandIn::new(steps);
    let mut all = vec![replay.material(&server.base)];
    all.extend(script);
    replay
        .stream(replay.command(&server.base, all, None))
        .finish(recorded(lines, &server.base), exit);
    replay.finish_script();
    server.finish();
    assert_nothing_stored(replay);
}

/// A run that ends in the browser: its first two recorded lines are the link and the wait.
fn run_in_browser(replay: &PairReplay, fresh: Fresh, before_material: Vec<Value>, lines: &str) {
    let mut lines = recorded(lines, &fresh.server.base);
    let after_the_sign_in = lines.split_off(2);
    // `run_after` checks the link and the wait against these same values.
    assert_eq!(
        lines,
        [
            json!({"event": "link", "url": approval_url(&fresh.server.base, &fresh.flow_id, &fresh.open_token),
                "comparison_phrase": PHRASE, "sensitive": true}),
            json!({"event": "waiting", "for": "sign_in"}),
        ]
    );
    fresh.run_after(
        replay,
        before_material,
        joined_script(replay),
        None,
        after_the_sign_in,
        0,
    );
    assert_joined(replay);
    assert_nothing_stored(replay);
}

/// What Connected Devices is asked after its material, until it has joined.
fn joined_script(replay: &PairReplay) -> Vec<Value> {
    let mut script = vec![no_copy(), replay.proofs(), replay.adopt()];
    if !replay.active {
        script.push(replay.status("pending"));
    }
    script.push(replay.status("active"));
    script
}

fn assert_nothing_stored(replay: &PairReplay) {
    fn check(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                check(&path);
            } else if fs::metadata(&path).unwrap().len() < 1024 * 1024 {
                assert_no_app_secret(&String::from_utf8_lossy(&fs::read(&path).unwrap()));
            }
        }
    }
    check(replay.run._dir.path());
}

#[test]
fn the_first_computer_joins_at_once_without_a_browser() {
    let mut replay = signed_in(PairReplay::new());
    replay.active = true;
    let mut steps = vec![replay.first_step()];
    steps.extend(join_steps(&replay));
    let script = joined_script(&replay);
    run(&replay, steps, script, "joined.jsonl", 0);
    assert_joined(&replay);
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert_eq!(machine.account, ACCOUNT);
    assert_eq!(machine.signin_method.as_deref(), Some("email"));
}

#[test]
fn a_new_pair_with_the_apps_sign_in_waits_without_extra_json() {
    let mut replay = signed_in(PairReplay::new());
    replay.active = true;
    let mut steps = vec![replay.first_step()];
    steps.extend(join_steps(&replay));
    let server = StandIn::new(steps);
    let mut script = vec![
        material_error(&replay, 4, "fed_target_unavailable"),
        material_error(&replay, 4, "not_ready"),
        replay.material(&server.base),
    ];
    script.extend(joined_script(&replay));
    let waits = replay.run._dir.path().join("waits");
    let mut command = replay.command(&server.base, script, None);
    command.env("CK_ACCOUNT_TEST_WAIT_LOG", &waits);
    replay
        .stream(command)
        .finish(recorded("joined.jsonl", &server.base), 0);
    assert_eq!(fs::read_to_string(waits).unwrap(), "3\n3\n");
    replay.finish_script();
    assert_eq!(
        server
            .requests()
            .iter()
            .filter(|request| request.path == "/v1/machine/enroll/first")
            .count(),
        1
    );
    server.finish();
    assert_joined(&replay);
    assert_nothing_stored(&replay);
}

#[test]
fn new_pair_never_ready_ends_with_the_original_refusal_and_no_request() {
    let replay = signed_in(PairReplay::new());
    let server = StandIn::new(vec![]);
    let refusals = vec![material_error(&replay, 4, "fed_target_unavailable"); 20];
    let waits = replay.run._dir.path().join("waits");
    let mut command = replay.command(&server.base, refusals, None);
    command.env("CK_ACCOUNT_TEST_WAIT_LOG", &waits);
    replay.stream(command).finish(vec![starting_refusal()], 4);
    assert_eq!(fs::read_to_string(waits).unwrap(), "3\n".repeat(20));
    replay.finish_script();
    server.finish();
    assert_no_pair_files(&replay);
    assert_nothing_stored(&replay);
}

#[test]
fn new_pair_stops_waiting_before_spending_the_apps_sign_in_reserve() {
    let replay = signed_in(PairReplay::new());
    let server = StandIn::new(vec![]);
    let refusals = vec![material_error(&replay, 4, "fed_target_unavailable"); 3];
    let waits = replay.run._dir.path().join("waits");
    let mut command = replay.command(&server.base, refusals, None);
    // At 263 seconds old, only two full polls fit before the 30-second reserve.
    command
        .env("CK_ACCOUNT_TEST_SIGN_IN_AGE_SECONDS", "263")
        .env("CK_ACCOUNT_TEST_WAIT_LOG", &waits);
    replay.stream(command).finish(vec![starting_refusal()], 4);
    assert_eq!(fs::read_to_string(waits).unwrap(), "3\n3\n");
    replay.finish_script();
    server.finish();
    assert_no_pair_files(&replay);
    assert_nothing_stored(&replay);
}

/// The app has just signed the person in to a new account, and has no terminal for `forget`.
#[test]
fn a_computer_of_a_deleted_account_joins_with_the_apps_sign_in() {
    let mut replay = signed_in(super::deleted::in_a_deleted_account());
    replay.active = true;
    let mut steps = vec![
        super::deleted::key_answer(403, "account_deleted"),
        replay.first_step(),
    ];
    steps.extend(join_steps(&replay));
    let script = joined_script(&replay);
    run(&replay, steps, script, "joined.jsonl", 0);
    assert_joined(&replay);
    assert_eq!(vault_keys(&replay), json!([SECOND_KEY_ID]));
}

#[test]
fn the_first_computer_can_wait_for_approval() {
    let replay = signed_in(PairReplay::new());
    let mut steps = vec![replay.first_step()];
    steps.extend(join_steps(&replay));
    let script = joined_script(&replay);
    run(&replay, steps, script, "waiting-for-approval.jsonl", 0);
    assert_joined(&replay);
}

/// The browser's start request is compared with the recorded computer's key and name, which
/// are also those of the first request.
#[test]
fn a_further_computer_goes_on_in_the_browser_with_the_same_key() {
    let mut replay = signed_in(with_two_keys(MACHINE_KEY_ID));
    replay.view_method = None;
    let fresh = Fresh::build(
        &replay,
        vec![replay.first_step().refusal(409, "not_first_computer")],
        true,
        join_steps(&replay),
        ACCOUNT,
    );
    let before = vec![replay.material(&fresh.server.base), cancel()];
    run_in_browser(&replay, fresh, before, "not-first-computer.jsonl");
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
}

/// Another computer joined between the two requests, so the registration is refused.
#[test]
fn losing_the_first_place_at_the_registration_goes_on_in_the_browser_with_the_same_key() {
    let mut replay = signed_in(with_two_keys(MACHINE_KEY_ID));
    replay.view_method = None;
    let mut earlier = vec![replay.first_step()];
    earlier.extend(refused_join(&replay, 409, "not_first_computer"));
    let fresh = Fresh::build(&replay, earlier, true, join_steps(&replay), ACCOUNT);
    let before = vec![
        replay.material(&fresh.server.base),
        no_copy(),
        replay.proofs(),
        cancel(),
    ];
    run_in_browser(
        &replay,
        fresh,
        before,
        "not-first-computer-at-registration.jsonl",
    );
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
}

/// A browser sign-in for the other account would join the computer there.
#[test]
fn the_browser_sign_in_must_be_for_the_apps_account() {
    let mut replay = signed_in(PairReplay::new());
    replay.view_method = None;
    let fresh = Fresh::build(
        &replay,
        vec![replay.first_step().refusal(409, "not_first_computer")],
        false,
        vec![],
        OTHER_ACCOUNT,
    );
    let before = vec![replay.material(&fresh.server.base), cancel()];
    let message = format!("Account mismatch: expected {ACCOUNT}, but the sign-in used {GITHUB_LOGIN}; refusing to sign.");
    fresh.run_after(
        &replay,
        before,
        vec![cancel()],
        None,
        vec![caused(
            refused("account_mismatch", &message),
            "account_mismatch",
            "sign_in",
            None,
        )],
        1,
    );
}

/// The recorded exchange as it would be with the vault key of `seed`. The tokens keep their
/// old signatures, which only the service checks.
fn flow_with_key(seed: [u8; 32]) -> Value {
    let replay = PairReplay::new().replay;
    let device = &replay.computer()["device"];
    let old = s(device, "machine_ed25519_hex");
    let new = hex(SigningKey::from_bytes(&seed).verifying_key().as_bytes());
    let pair_fingerprint = |key: &str| {
        PairApprovalFingerprint::from_public_keys_hex(
            key,
            s(device, "x25519_hex"),
            s(device, "ed25519_hex"),
        )
        .unwrap()
        .to_hex()
    };
    let text = replay
        .flow
        .to_string()
        .replace(old, &new)
        .replace(&pair_fingerprint(old), &pair_fingerprint(&new));
    let mut flow: Value = serde_json::from_str(&text).unwrap();
    let case = flow["cases"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|case| case["name"] == "enforced: pair challenge")
        .unwrap();
    let mut request = body(case, "request");
    for member in ["enrollment_authorization", "attestation"] {
        let mut parts: Vec<_> = s(&request, member).split('.').map(str::to_owned).collect();
        let payload = String::from_utf8(URL_SAFE_NO_PAD.decode(&parts[1]).unwrap()).unwrap();
        let changed = payload.replace(
            &machine::fingerprint(old).unwrap(),
            &machine::fingerprint(&new).unwrap(),
        );
        assert_ne!(payload, changed);
        parts[1] = URL_SAFE_NO_PAD.encode(changed);
        request[member] = json!(parts.join("."));
    }
    case["request"]["body"] = json!(request.to_string());
    flow
}

/// The service says that a key is retired only at the registration, after the key has
/// signed. `first_step` checks that both requests carry the same sign-in.
#[test]
fn a_retired_key_is_replaced_and_the_new_one_joins_with_the_same_sign_in() {
    let mut replay = signed_in(with_two_keys(SECOND_KEY_ID));
    replay.active = true;
    // `with_two_keys` gives the first key this seed.
    let mut retired = PairReplay::new();
    retired.replay.flow = flow_with_key([0x42; 32]);
    let mut steps = vec![
        retired.first_step(),
        retired.challenge_step(retired.challenge()),
        Step::new("POST", "/v1/device/pair", Value::Null).refusal(409, "key_retired"),
        replay.first_step(),
    ];
    steps.extend(join_steps(&replay));
    let server = StandIn::new(steps);
    let mut script = vec![
        retired.material(&server.base),
        permissions::supported_probe(),
        permissions::confirm(0),
        no_copy(),
        retired.proofs(),
        cancel(),
        replay.material(&server.base),
    ];
    script.extend(joined_script(&replay));
    replay
        .stream(replay.command(&server.base, script, None))
        .finish(recorded("retired-key.jsonl", &server.base), 0);
    replay.finish_script();
    server.finish();
    assert_joined(&replay);
    assert_nothing_stored(&replay);
    assert_eq!(permissions::probe_count(&replay), 1);
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID, SECOND_KEY_ID]));
}

#[test]
fn a_lost_reply_is_asked_for_again_with_the_same_key_and_body() {
    let mut replay = signed_in(PairReplay::new());
    replay.active = true;
    let mut steps = vec![
        replay.first_step().disconnect(),
        replay.first_step().refusal(503, "approval_unavailable"),
        replay.first_step().status(502).raw_reply("not JSON"),
        replay.first_step(),
    ];
    steps.extend(join_steps(&replay));
    let server = StandIn::new(steps);
    let mut script = vec![replay.material(&server.base)];
    script.extend(joined_script(&replay));
    replay
        .stream(replay.command(&server.base, script, None))
        .finish(vec![done()], 0);
    replay.finish_script();
    let requests = server.requests();
    let (first, repeats) = requests[..4].split_first().unwrap();
    for repeat in repeats {
        assert_eq!(repeat.path, "/v1/machine/enroll/first");
        assert_eq!(repeat.raw_body, first.raw_body);
        assert_eq!(repeat.bearer(), first.bearer());
    }
    server.finish();
    assert_joined(&replay);
}

/// Runs into the given answers of the route, and returns the vault's keys at the end.
fn refused_first(steps: Vec<Step>, code: &str, message: &str, exit: i32) -> Value {
    refused_first_with(steps, refused(code, message), exit)
}

fn refused_first_with(steps: Vec<Step>, line: Value, exit: i32) -> Value {
    let replay = signed_in(with_two_keys(MACHINE_KEY_ID));
    let server = StandIn::new(steps);
    let script = vec![replay.material(&server.base), cancel()];
    replay
        .stream(replay.command(&server.base, script, None))
        .finish(vec![line], exit);
    replay.finish_script();
    server.finish();
    assert!(!replay.run.registration.exists());
    assert_nothing_stored(&replay);
    vault_keys(&replay)
}

fn first_route() -> Step {
    Step::new("POST", "/v1/machine/enroll/first", Value::Null)
}

#[test]
fn a_reply_that_stays_lost_ends_the_run_after_three_repeats() {
    // `approval_unavailable` is one of the 503 codes this route sends, without a
    // `Retry-After` header, so the fixed 1, 2, 4 second waits apply.
    let unavailable = || first_route().refusal(503, "approval_unavailable");
    refused_first(
        (0..4).map(|_| unavailable()).collect(),
        "approval_unavailable",
        "account service refused the request (503 Service Unavailable). Approval is temporarily unavailable. Try again later. [approval_unavailable]",
        1,
    );
}

#[test]
fn an_address_conflict_requires_both_the_status_and_the_service_code() {
    for (status, title, attempts) in [(409, "Conflict", 1), (503, "Service Unavailable", 4)] {
        let line = refused("service_refused", &format!("account service refused the request ({status} {title}). This address already has a CortexKit account that you opened with another way to sign in. Nothing was changed. Try again with the way you used before, for example --method passkey. [address_has_account]"));
        let expected = if status == 409 {
            caused(line, "address_has_account", "sign_in", None)
        } else {
            line
        };
        refused_first_with(
            (0..attempts)
                .map(|_| first_route().refusal(status, "address_has_account"))
                .collect(),
            expected,
            1,
        );
    }
}

#[test]
fn a_known_refusal_keeps_the_services_code_and_an_unknown_one_does_not() {
    let cooldown = json!({"error": "enrollment_cooldown", "retry_after_s": 5 * 3600});
    for (step, code, message, exit) in [
        (first_route().refusal(401, "auth_failed"), "auth_failed",
            "account service refused the request (401 Unauthorized). Authentication failed. [auth_failed]", 1),
        (first_route().refusal(403, "signin_context_required"), "signin_context_required",
            "account service refused the request (403 Forbidden). This sign-in is too old or can't add a computer. Sign in again. [signin_context_required]", 1),
        (first_route().refusal(409, "later_reason"), "service_refused",
            "account service refused the request (409 Conflict). This version of ck account doesn't know the reason. [later_reason]", 1),
        // Codes the route never sends are not kept under the service's code, even where
        // another route uses them.
        (first_route().refusal(409, "key_already_enrolled"), "service_refused",
            "account service refused the request (409 Conflict). The computer key is already enrolled. [key_already_enrolled]", 1),
        (first_route().refusal(409, "enrollment_conflict"), "service_refused",
            "account service refused the request (409 Conflict). The enrollment conflicts with another request. [enrollment_conflict]", 1),
        (first_route().refusal(403, "account_deleted"), "account_deleted",
            "This account no longer exists, so this computer didn't join it. To join another account, run `ck account login --pair`.", 5),
        (first_route().refusal(409, "account_deletion_pending"), "account_deletion_pending", deletion::PENDING_MESSAGE, 6),
    ] {
        let line = expected_first_refusal(code, message);
        let keys = refused_first_with(vec![step], line, exit);
        assert_eq!(keys, json!([MACHINE_KEY_ID]), "{code}");
    }
    let mut line = caused(refused("service_refused", "An earlier request to join this computer was cancelled or declined. The account accepts a new one in 5 hours. Run the same command again then."), "enrollment_cooldown", "wait", None);
    line["retry_after_s"] = json!(5 * 3600);
    let step = first_route().status(429).raw_reply(cooldown.to_string());
    assert_eq!(
        refused_first_with(vec![step], line, 1),
        json!([MACHINE_KEY_ID])
    );
}

/// The program refuses the input before it touches the service, the vault, Connected
/// Devices or its own files.
fn refuses_input(input: &str, close: bool, lines: Vec<Value>) {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    let mut command = replay.command(&server.base, vec![], None);
    let mut stream = Stream::start(command.arg("--signed-in"));
    stream.write(input);
    if close {
        drop(stream.child.stdin.take());
    }
    stream.finish(lines, 1);
    assert!(server.requests().is_empty());
    server.finish();
    assert!(!replay.run.paths.machine.exists());
    assert!(!replay.run.paths.enrollment.exists());
    assert_nothing_stored(&replay);
}

#[test]
fn input_that_is_not_the_apps_sign_in_is_refused_before_anything_happens() {
    refuses_input("not JSON\n", false, recorded("bad-input.jsonl", ""));
    let valid: Value = serde_json::from_str(&app_line(ACCOUNT, ACCOUNT)).unwrap();
    let changed = |member: &str, value: Value| {
        let mut line = valid.clone();
        line[member] = value;
        line.to_string()
    };
    let without = |member: &str| {
        let mut line = valid.clone();
        line.as_object_mut().unwrap().remove(member);
        line.to_string()
    };
    let text = valid.to_string();
    let mut inputs = vec![
        String::new(),
        format!(
            "[\"{ACCOUNT}\", {}, {}]",
            valid["account_jwt"], valid["signin_context"]
        ),
        serde_json::to_string_pretty(&valid).unwrap(),
        format!("{text} {text}"),
        text.replacen(
            '{',
            &format!("{{\"signin_context\":\"{SIGNIN_CONTEXT}\","),
            1,
        ),
        changed(SIGNIN_CONTEXT, json!("unknown member")),
        changed("account", json!("somebody")),
        changed("account_jwt", json!(APP_TOKEN_SIGNATURE)),
        changed(
            "account_jwt",
            json!(app_token(ACCOUNT).replacen('.', "\n.", 1)),
        ),
        changed("signin_context", json!("a".repeat(16 * 1024 - 500))) + &" ".repeat(500),
    ];
    for member in ["account", "account_jwt", "signin_context"] {
        inputs.push(without(member));
        for value in [json!(""), json!(null), json!(1)] {
            inputs.push(changed(member, value));
        }
    }
    for input in inputs {
        refuses_input(
            &format!("{input}\n"),
            false,
            vec![refused("invalid_sign_in_input", INVALID_INPUT)],
        );
    }
    refuses_input(
        "",
        true,
        vec![refused("invalid_sign_in_input", INVALID_INPUT)],
    );
}

#[test]
fn an_app_that_writes_nothing_is_refused_after_ten_seconds() {
    let started = std::time::Instant::now();
    refuses_input(
        &app_line(ACCOUNT, ACCOUNT)[..40],
        false,
        vec![refused(
            "invalid_sign_in_input",
            "No sign-in arrived from the app within 10 seconds. Start again in the app.",
        )],
    );
    assert!(started.elapsed() >= Duration::from_secs(10));
}

#[test]
fn a_token_of_another_account_is_refused_before_anything_happens() {
    let mut lines = recorded("other-account.jsonl", "");
    assert_eq!(lines.len(), 1);
    let line = caused(lines.pop().unwrap(), "account_mismatch", "sign_in", "no");
    refuses_input(&app_line(ACCOUNT, OTHER_ACCOUNT), false, vec![line]);
}

#[test]
fn signed_in_works_only_with_pair_and_json_and_without_account() {
    for args in [
        &["--signed-in"][..],
        &["--signed-in", "--pair"][..],
        &["--signed-in", "--json"][..],
        &["--signed-in", "--pair", "--json", "--account", ACCOUNT][..],
    ] {
        let replay = PairReplay::new();
        let server = StandIn::new(vec![]);
        let mut stream = Stream::start(replay.cli(&server.base).arg("login").args(args));
        // Nothing is written: the program must not even wait for the app's line.
        stream.finish(vec![], 2);
        assert!(server.requests().is_empty(), "{args:?}");
        server.finish();
        assert!(!replay.run.paths.machine.exists(), "{args:?}");
    }
}

/// The stand-in has no step for the new route, so a request to it would fail these runs.
#[test]
fn a_computer_that_is_in_the_account_or_waits_there_never_asks_to_be_the_first() {
    let replay = signed_in(PairReplay::new());
    let mut steps = vec![replay.pending_poll()];
    steps.extend(replay.collect_steps());
    let key_id = s(&replay.registered()["enrollment"]["machine"], "key_id").to_owned();
    steps.extend(super::account_key::key_works(&key_id));
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    let mut machine = Machine::load(&replay.run.paths.machine).unwrap();
    machine.signin_method = Some("email".into());
    machine.save(&replay.run.paths.machine).unwrap();
    let script = vec![
        replay.adopt(),
        replay.status("pending"),
        replay.status("active"),
    ];
    replay
        .stream(replay.command(&server.base, script, None))
        .finish(vec![resumed(), code_event(), approval_wait(), done()], 0);
    replay.finish_script();
    replay
        .stream(replay.command(&server.base, vec![replay.status("active")], None))
        .finish(vec![done()], 0);
    replay.finish_script();
    server.finish();
}

// --- Recorded samples from `fixtures/first-computer-v1` (the service's own recordings). ---

fn vector_fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/first-computer-v1")
        .join(name);
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn vector_case<'a>(file: &'a Value, name: &str) -> &'a Value {
    file["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("recorded case {name}"))
}

fn jwt_payload(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

fn jwt_account(jwt: &str) -> String {
    s(&jwt_payload(jwt), "account_id").to_owned()
}

/// The stdin line an app writes after the recorded email-code sign-in.
fn vector_app_line(signin_reply: &Value) -> String {
    let line = json!({
        "account": jwt_account(s(signin_reply, "account_jwt")),
        "account_jwt": signin_reply["account_jwt"],
        "signin_context": signin_reply["signin_context"],
    });
    format!("{line}\n")
}

fn recorded_reply_step(case: &Value) -> Step {
    let method: &'static str = match s(&case["request"], "method") {
        "POST" => "POST",
        "GET" => "GET",
        other => panic!("unexpected recorded method {other}"),
    };
    let mut step = Step::new(method, s(&case["request"], "path").to_owned(), Value::Null)
        .status(case["reply"]["status"].as_u64().unwrap() as u16)
        .raw_reply(s(&case["reply"], "body").to_owned());
    for (name, value) in case["reply"]["headers"].as_object().unwrap() {
        step = step.header(name.clone(), value.as_str().unwrap().to_owned());
    }
    step
}

/// A step for `/v1/machine/enroll/first` answered with `reply_case`'s recorded reply.
/// Our request must carry exactly the four documented members and the recorded bearer and
/// sign-in context; the platform is this build's and the label uses Unicode normalization
/// form C (NFC).
fn vector_first_step(req_case: &Value, reply_case: &Value) -> Step {
    let recorded = body(req_case, "request");
    let expected = json!({
        "signin_context": recorded["signin_context"],
        "ed25519_pubkey_hex": recorded["ed25519_pubkey_hex"],
        "label": machine::nfc_name(s(&recorded, "label")),
        "platform": test_platform(),
    });
    let expected_bearer = s(&req_case["request"], "authorization")
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    recorded_reply_step(reply_case).expect(move |req| {
        assert_eq!(req.bearer(), Some(expected_bearer.as_str()));
        assert_eq!(req.body(), &expected, "request to /v1/machine/enroll/first");
        assert_eq!(req.body().as_object().unwrap().len(), 4);
    })
}

/// The `app` line for a route refusal whose bearer is a person's token our program can
/// present. A machine token (`typ: ck-worker+jwt`) is refused on stdin, so its bearer is
/// replaced by `one sign-in`'s human token when only the refusal reply is replayed.
fn app_line_for_refusal(case: &Value, fallback_signin: &Value) -> String {
    let auth = s(&case["request"], "authorization");
    let token = auth.strip_prefix("Bearer ").unwrap();
    let payload = jwt_payload(token);
    if payload.get("sub").and_then(Value::as_str).is_some() {
        vector_app_line(&json!({
            "account_jwt": token,
            "signin_context": body(case, "request")["signin_context"],
        }))
    } else {
        assert_eq!(
            payload.get("account_id"),
            None,
            "machine token has no account_id"
        );
        assert_eq!(payload.get("sub"), None, "machine token has no sub");
        vector_app_line(&json!({
            "account_jwt": fallback_signin["account_jwt"],
            "signin_context": fallback_signin["signin_context"],
        }))
    }
}

fn done_for(account: &str) -> Value {
    json!({"event": "done", "account": account})
}

fn assert_no_vector_secrets(replay: &PairReplay, signin_reply: &Value) {
    fn visit(dir: &Path, secrets: &[String]) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(&path, secrets);
            } else {
                let bytes = fs::read(&path).unwrap();
                if let Ok(text) = String::from_utf8(bytes) {
                    for secret in secrets {
                        assert!(!text.contains(secret.as_str()), "secret in {path:?}");
                    }
                }
            }
        }
    }
    let jwt = s(signin_reply, "account_jwt");
    let signature = jwt.rsplit('.').next().unwrap().to_owned();
    let secrets = [signature, s(signin_reply, "signin_context").to_owned()];
    visit(replay.run._dir.path(), &secrets);
}

#[test]
fn vendored_first_computer_samples_match_published_checksums() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/first-computer-v1");
    let sums = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    let pinned = [
        (
            "flow.json",
            "ad533ea19e01d0a71377aeac58ebf337549a41068633b7d8689c80e3fa75d4b3",
        ),
        (
            "refusals.json",
            "7c25a00c1bf38c91168b1b3d7ae3fce4e678240b832b090bad6c2dd1b6dd3be7",
        ),
    ];
    let mut lines = sums.lines();
    for (name, digest) in pinned {
        let line = lines.next().expect("a checksum line per vendored file");
        assert_eq!(line, format!("{digest}  {name}"));
        let bytes = fs::read(dir.join(name)).unwrap();
        assert_eq!(hex(&Sha256::digest(&bytes)), digest, "{name}");
    }
    assert_eq!(lines.next(), None, "no unpinned file in SHA256SUMS");
    assert!(
        !dir.join("mails.json").exists(),
        "mails.json is not vendored"
    );
    let readme = fs::read_to_string(dir.join("README.md")).unwrap();
    assert!(
        readme.contains("mails.json"),
        "README says mails.json is left out"
    );
    assert!(
        readme.contains("test-vectors/first-computer/"),
        "README names the source"
    );
}

/// Connected Devices answering with the recorded pair proofs, for in-process replays.
fn vector_join_proofs(pair_case: &Value) -> crate::RecordedJoin {
    let request = body(pair_case, "request");
    crate::RecordedJoin {
        proofs: Proofs {
            device_ed25519_sig_hex: s(&request, "device_ed25519_sig_hex").into(),
            device_x25519_proof_hex: s(&request, "device_x25519_proof_hex").into(),
        },
        adopted: Mutex::new(Vec::new()),
        unavailable_first: Cell::new(false),
        states: Mutex::new(vec!["active"]),
        status_calls: Cell::new(0),
        before_hand_over: Cell::new(None),
        cancels: Cell::new(0),
        copies: Cell::new(0),
    }
}

/// `Staged` with the recorded platform and capabilities, so `pair_login::register`
/// builds the recorded pair-challenge body and metadata hash on every build host.
fn vector_staged(challenge_case: &Value) -> cortexkit_account_cli::pair_login::Staged {
    let request = body(challenge_case, "request");
    cortexkit_account_cli::pair_login::Staged {
        material: Material {
            x25519_pubkey_hex: s(&request, "x25519_pubkey_hex").to_owned(),
            ed25519_pubkey_hex: s(&request, "ed25519_pubkey_hex").to_owned(),
            platform: s(&request, "platform").to_owned(),
            push_seal_pubkey_hex: None,
            capabilities: serde_json::from_value(request["capabilities"].clone()).unwrap(),
            rendezvous_url: "https://rdv.cortexkit.io".into(),
        },
        machine_key_id: MACHINE_KEY_ID.into(),
    }
}

fn vector_machine_signer(computer: &Value) -> VectorSigner {
    VectorSigner(seed(s(computer, "machine_ed25519_seed_hex")))
}

fn verify_recorded_machine_sig(challenge_case: &Value, pair_case: &Value, label: &str) {
    let ch_req = body(challenge_case, "request");
    let ch_rep = body(challenge_case, "reply");
    let pair_req = body(pair_case, "request");
    let challenge: PairChallenge = serde_json::from_value(ch_rep).unwrap();
    let keys = PairKeys {
        machine_ed25519_hex: s(&ch_req, "machine_ed25519_pubkey_hex").to_owned(),
        x25519_hex: s(&ch_req, "x25519_pubkey_hex").to_owned(),
        ed25519_hex: s(&ch_req, "ed25519_pubkey_hex").to_owned(),
    };
    let metadata = PairMetadata {
        capabilities: serde_json::from_value(ch_req["capabilities"].clone()).unwrap(),
        name: label.to_owned(),
        platform: s(&ch_req, "platform").to_owned(),
        push_seal_pubkey_hex: None,
    };
    let message = pair_machine_transcript(&challenge, &keys, &metadata).unwrap();
    assert_eq!(
        String::from_utf8(message.clone()).unwrap(),
        format!("ck-pair-machine-v1|{}", challenge.transcript_body)
    );
    let key_bytes: [u8; 32] = machine::unhex(&keys.machine_ed25519_hex, 32)
        .unwrap()
        .try_into()
        .unwrap();
    let sig_bytes: [u8; 64] = machine::unhex(s(&pair_req, "machine_sig_hex"), 64)
        .unwrap()
        .try_into()
        .unwrap();
    let verifying = VerifyingKey::from_bytes(&key_bytes).unwrap();
    verifying
        .verify(&message, &ed25519_dalek::Signature::from_bytes(&sig_bytes))
        .expect("recorded pair signature verifies with the published public key");
}

/// A recorded pair-challenge or `/v1/device/pair` exchange, with its exact body members.
fn vector_pair_step(case: &Value) -> Step {
    let expected = body(case, "request");
    let auth = case["request"]["authorization"].as_str().map(str::to_owned);
    let name = s(case, "name").to_owned();
    recorded_reply_step(case).expect(move |req| {
        assert_eq!(req.body(), &expected, "{name} body");
        assert_eq!(
            req.header("authorization"),
            auth.as_deref(),
            "{name} bearer"
        );
    })
}

#[tokio::test]
async fn flow_one_sign_in_requests_replies_and_signatures_match_the_service() {
    let flow = vector_fixture("flow.json");
    let computer = &flow["computers"]["first"];
    let label = s(computer, "name");
    let signin = body(
        vector_case(&flow, "one sign-in: sign in with the code"),
        "reply",
    );
    let lost = vector_case(&flow, "one sign-in: first computer, reply lost");
    let asked = vector_case(&flow, "one sign-in: first computer, asked again");
    let challenge = vector_case(&flow, "one sign-in: pair challenge");
    let pair = vector_case(&flow, "one sign-in: pair");

    // `/v1/machine/enroll/first` answers into the same `Completed` type as `/v1/machine/complete`.
    let typed: cortexkit_account_cli::machine::Completed =
        serde_json::from_str(s(&asked["reply"], "body")).unwrap();
    assert_eq!(
        typed.authorization.as_str(),
        s(&body(asked, "reply"), "enrollment_authorization")
    );
    assert_eq!(
        typed.attestation.as_str(),
        s(&body(asked, "reply"), "attestation")
    );

    let line = vector_app_line(&signin);
    let sign_in = AppSignIn::from_line(line.as_bytes()).unwrap();
    assert_eq!(sign_in.account(), jwt_account(s(&signin, "account_jwt")));

    let signer = vector_machine_signer(computer);
    let public = signer.public_key().unwrap();
    assert_eq!(public, s(&computer["device"], "machine_ed25519_hex"));

    let server = StandIn::new(vec![
        vector_first_step(lost, lost).disconnect(),
        vector_first_step(asked, asked),
        vector_pair_step(challenge),
        vector_pair_step(pair),
    ]);
    let client = server.client();
    let waits = RefCell::new(Vec::new());
    let completed = sign_in
        .join_with_wait(&client, &public, label, |delay| {
            waits.borrow_mut().push(delay);
            async {}
        })
        .await
        .unwrap();
    assert_eq!(
        &*waits.borrow(),
        &[Duration::from_secs(1)],
        "a lost reply without a refusal uses the first fixed wait"
    );
    // The repeat's reply is the one used: its flow id, not the lost reply's, is followed.
    let flow_id = completed.flow_id().unwrap();
    assert_eq!(flow_id, s(&body(challenge, "reply"), "flow_id"));
    let lost_att_flow = jwt_payload(s(&body(lost, "reply"), "attestation"))["flow"].clone();
    assert_ne!(json!(flow_id), lost_att_flow);

    let join = vector_join_proofs(pair);
    let run = run_dir();
    let rendezvous = pair_login::Rendezvous::new(&server.base).unwrap();
    let pending = pair_login::register(
        &client,
        &rendezvous,
        &join,
        &signer,
        &public,
        label,
        &vector_staged(challenge),
        SignedIn {
            flow_id: &flow_id,
            completed,
        },
        &run.paths,
        &run.registration,
    )
    .await
    .unwrap();
    assert_eq!(pending.account, sign_in.account());
    assert_eq!(
        pending.device_id,
        s(&body(pair, "reply")["enrollment"], "enrollment_id")
    );
    assert_eq!(join.cancels.get(), 0);

    let requests = server.requests();
    server.finish();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[0].raw_body, requests[1].raw_body);
    assert_eq!(requests[0].bearer(), requests[1].bearer());
    verify_recorded_machine_sig(challenge, pair, label);
    // The signature this computer's vault key made for the recorded challenge is the
    // recorded bytes themselves, not just a valid signature.
    let ch_req = body(challenge, "request");
    let ch_rep = body(challenge, "reply");
    let challenge_struct: PairChallenge = serde_json::from_value(ch_rep).unwrap();
    let message = pair_machine_transcript(
        &challenge_struct,
        &PairKeys {
            machine_ed25519_hex: s(&ch_req, "machine_ed25519_pubkey_hex").to_owned(),
            x25519_hex: s(&ch_req, "x25519_pubkey_hex").to_owned(),
            ed25519_hex: s(&ch_req, "ed25519_pubkey_hex").to_owned(),
        },
        &PairMetadata {
            capabilities: serde_json::from_value(ch_req["capabilities"].clone()).unwrap(),
            name: label.to_owned(),
            platform: s(&ch_req, "platform").to_owned(),
            push_seal_pubkey_hex: None,
        },
    )
    .unwrap();
    assert_eq!(
        signer.sign(&message).unwrap().signature_hex,
        s(&body(pair, "request"), "machine_sig_hex")
    );
}

#[tokio::test]
async fn flow_old_key_replaces_key_at_key_retired_with_the_same_sign_in() {
    let flow = vector_fixture("flow.json");
    let old_computer = &flow["computers"]["returning"];
    let new_computer = &flow["computers"]["returning_new_key"];
    let label = s(old_computer, "name");
    assert_eq!(label, s(new_computer, "name"));
    let signin = body(
        vector_case(&flow, "old key: sign in with the code"),
        "reply",
    );
    let first_route_old = vector_case(&flow, "old key: first computer");
    let old_challenge = vector_case(&flow, "old key: pair challenge");
    let old_pair = vector_case(&flow, "old key: pair");
    let first_route_new = vector_case(&flow, "old key: the same sign-in with a new key");
    let new_challenge = vector_case(&flow, "old key: new key: pair challenge");
    let new_pair = vector_case(&flow, "old key: new key: pair");
    assert_eq!(body(old_pair, "reply"), json!({"error": "key_retired"}));

    let sign_in = AppSignIn::from_line(vector_app_line(&signin).as_bytes()).unwrap();
    let old_signer = vector_machine_signer(old_computer);
    let new_signer = vector_machine_signer(new_computer);
    let old_public = old_signer.public_key().unwrap();
    let new_public = new_signer.public_key().unwrap();
    assert_ne!(old_public, new_public);

    let server = StandIn::new(vec![
        vector_first_step(first_route_old, first_route_old),
        vector_pair_step(old_challenge),
        vector_pair_step(old_pair),
        vector_first_step(first_route_new, first_route_new),
        vector_pair_step(new_challenge),
        vector_pair_step(new_pair),
    ]);
    let client = server.client();
    let no_wait = |_: Duration| async {};

    let completed_old = sign_in
        .join_with_wait(&client, &old_public, label, no_wait)
        .await
        .unwrap();
    let flow_old = completed_old.flow_id().unwrap();
    let run_old = run_dir();
    let error = pair_login::register(
        &client,
        &pair_login::Rendezvous::new(&server.base).unwrap(),
        &vector_join_proofs(old_pair),
        &old_signer,
        &old_public,
        label,
        &vector_staged(old_challenge),
        SignedIn {
            flow_id: &flow_old,
            completed: completed_old,
        },
        &run_old.paths,
        &run_old.registration,
    )
    .await
    .expect_err("a retired key is refused at the registration");
    let PairError::Machine(machine::Error::Client(client_error)) = &error else {
        panic!("expected a client refusal from the registration, got {error:?}");
    };
    assert!(pair_login::key_retired(client_error), "{client_error}");
    assert_eq!(client_error_status(client_error), 409);

    assert!(sign_in.lasts_for_another_key());
    let completed_new = sign_in
        .join_with_wait(&client, &new_public, label, no_wait)
        .await
        .unwrap();
    let flow_new = completed_new.flow_id().unwrap();
    assert_ne!(flow_new, flow_old);
    let run_new = run_dir();
    let pending = pair_login::register(
        &client,
        &pair_login::Rendezvous::new(&server.base).unwrap(),
        &vector_join_proofs(new_pair),
        &new_signer,
        &new_public,
        label,
        &vector_staged(new_challenge),
        SignedIn {
            flow_id: &flow_new,
            completed: completed_new,
        },
        &run_new.paths,
        &run_new.registration,
    )
    .await
    .unwrap();

    let requests = server.requests();
    server.finish();
    assert_eq!(pending.account, sign_in.account());
    assert_eq!(
        pending.device_id,
        s(&body(new_pair, "reply")["enrollment"], "enrollment_id")
    );
    // Both requests to `/v1/machine/enroll/first` carry the one recorded sign-in.
    let recorded_context = s(&body(first_route_old, "request"), "signin_context").to_owned();
    for index in [0, 3] {
        assert_eq!(
            s(requests[index].body(), "signin_context"),
            recorded_context.as_str(),
            "request {index} signin_context"
        );
    }
    assert_eq!(requests[0].bearer(), requests[3].bearer());
    assert_ne!(requests[0].raw_body, requests[3].raw_body);
    assert_eq!(
        s(requests[0].body(), "ed25519_pubkey_hex"),
        old_public.as_str()
    );
    assert_eq!(
        s(requests[3].body(), "ed25519_pubkey_hex"),
        new_public.as_str()
    );
    verify_recorded_machine_sig(old_challenge, old_pair, label);
    verify_recorded_machine_sig(new_challenge, new_pair, label);
}

fn client_error_status(error: &ClientError) -> u16 {
    match error {
        ClientError::Api { status, .. } => status.as_u16(),
        other => panic!("expected an API refusal, got {other}"),
    }
}

/// A `PairReplay` wired to one of `flow.json`'s computers and its recorded cases, so the
/// program's pair steps and browser fallback can run against them. `mode` is a tag added
/// only to this test's in-memory `flow` copy.
fn vector_replay(
    computer: &Value,
    mode: &'static str,
    challenge_case: &Value,
    pair_case: &Value,
    collect_challenge_case: &Value,
    collect_case: &Value,
) -> PairReplay {
    let mut replay = PairReplay::new();
    replay.replay.mode = mode;
    replay.replay.flow["computers"][mode] = computer.clone();
    for (suffix, source) in [
        ("pair challenge", challenge_case),
        ("pair", pair_case),
        // An active view for `PairReplay::active_view` (the pair reply is already active).
        ("status after both halves collected", pair_case),
        (
            "after approval: machine collect challenge",
            collect_challenge_case,
        ),
        ("after approval: machine collect", collect_case),
    ] {
        let mut case = source.clone();
        case["name"] = json!(format!("{mode}: {suffix}"));
        replay.replay.flow["cases"]
            .as_array_mut()
            .unwrap()
            .push(case);
    }
    replay.view_method = Some("email");
    replay.active = true;
    replay.ck = platform::native_vault(
        replay.run._dir.path(),
        json!({
            "mode": "pair-login",
            "seeds": { MACHINE_KEY_ID: computer["machine_ed25519_seed_hex"] },
        }),
    );
    replay
}

#[test]
fn binary_replays_one_sign_in_lost_reply_and_pair() {
    let flow = vector_fixture("flow.json");
    let computer = &flow["computers"]["first"];
    let signin = body(
        vector_case(&flow, "one sign-in: sign in with the code"),
        "reply",
    );
    let lost = vector_case(&flow, "one sign-in: first computer, reply lost");
    let asked = vector_case(&flow, "one sign-in: first computer, asked again");
    let account = jwt_account(s(&signin, "account_jwt"));

    let mut replay = vector_replay(
        computer,
        "vec-one",
        vector_case(&flow, "one sign-in: pair challenge"),
        vector_case(&flow, "one sign-in: pair"),
        vector_case(&flow, "one sign-in: vault collect challenge"),
        vector_case(&flow, "one sign-in: vault collect"),
    );
    replay.app_input = Some(vector_app_line(&signin));

    let mut steps = vec![
        vector_first_step(lost, lost).disconnect(),
        vector_first_step(asked, asked),
    ];
    steps.extend(join_steps(&replay));
    let server = StandIn::new(steps);
    let mut script = vec![replay.material(&server.base)];
    script.extend(joined_script(&replay));
    replay
        .stream(replay.command(&server.base, script, None))
        .finish(vec![done_for(&account)], 0);
    replay.finish_script();
    let requests = server.requests();
    server.finish();

    assert_eq!(requests.len(), 7);
    assert_eq!(requests[0].raw_body, requests[1].raw_body);
    assert_eq!(requests[0].bearer(), requests[1].bearer());
    assert_joined(&replay);
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert_eq!(machine.account, account);
    assert_eq!(
        machine.public_key_hex,
        s(&computer["device"], "machine_ed25519_hex")
    );
    assert_eq!(machine.signin_method.as_deref(), Some("email"));
    assert_nothing_stored(&replay);
    assert_no_vector_secrets(&replay, &signin);
}

#[test]
fn binary_replays_old_key_key_retired_then_new_key_with_same_sign_in() {
    let flow = vector_fixture("flow.json");
    let old_computer = &flow["computers"]["returning"];
    let new_computer = &flow["computers"]["returning_new_key"];
    let signin = body(
        vector_case(&flow, "old key: sign in with the code"),
        "reply",
    );
    let old_first = vector_case(&flow, "old key: first computer");
    let old_pair = vector_case(&flow, "old key: pair");
    let new_first = vector_case(&flow, "old key: the same sign-in with a new key");
    let account = jwt_account(s(&signin, "account_jwt"));
    let old_public = s(&old_computer["device"], "machine_ed25519_hex").to_owned();
    let new_public = s(&new_computer["device"], "machine_ed25519_hex").to_owned();

    let new_vault_challenge = vector_case(&flow, "old key: new key: vault collect challenge");
    let new_vault_collect = vector_case(&flow, "old key: new key: vault collect");
    let retired = vector_replay(
        old_computer,
        "vec-old",
        vector_case(&flow, "old key: pair challenge"),
        old_pair,
        new_vault_challenge,
        new_vault_collect,
    );
    let mut replay = vector_replay(
        new_computer,
        "vec-new",
        vector_case(&flow, "old key: new key: pair challenge"),
        vector_case(&flow, "old key: new key: pair"),
        new_vault_challenge,
        new_vault_collect,
    );
    replay.key_id = SECOND_KEY_ID;
    replay.ck = platform::native_vault(
        replay.run._dir.path(),
        json!({
            "mode": "pair-login",
            "seeds": {
                MACHINE_KEY_ID: old_computer["machine_ed25519_seed_hex"],
                SECOND_KEY_ID: new_computer["machine_ed25519_seed_hex"],
            },
        }),
    );
    replay.app_input = Some(vector_app_line(&signin));

    let mut steps = vec![
        vector_first_step(old_first, old_first),
        retired.challenge_step(retired.challenge()),
        retired
            .pair_step()
            .status(409)
            .raw_reply(s(&old_pair["reply"], "body").to_owned()),
        vector_first_step(new_first, new_first),
    ];
    steps.extend(join_steps(&replay));
    let server = StandIn::new(steps);
    let mut script = vec![
        retired.material(&server.base),
        permissions::supported_probe(),
        json!({"step": "shared-permissions", "account": account, "exit": 0}),
        no_copy(),
        retired.proofs(),
        cancel(),
        replay.material(&server.base),
    ];
    script.extend(joined_script(&replay));
    replay
        .stream(replay.command(&server.base, script, None))
        .finish(vec![done_for(&account)], 0);
    replay.finish_script();
    assert_eq!(permissions::probe_count(&replay), 1);
    let requests = server.requests();
    server.finish();

    assert_eq!(requests.len(), 9);
    let to_route: Vec<_> = requests
        .iter()
        .filter(|req| req.path == "/v1/machine/enroll/first")
        .collect();
    assert_eq!(
        to_route.len(),
        2,
        "asked the route, then once more for the new key"
    );
    assert_eq!(
        s(to_route[0].body(), "signin_context"),
        s(to_route[1].body(), "signin_context")
    );
    assert_eq!(to_route[0].bearer(), to_route[1].bearer());
    assert_eq!(
        s(to_route[0].body(), "ed25519_pubkey_hex"),
        old_public.as_str()
    );
    assert_eq!(
        s(to_route[1].body(), "ed25519_pubkey_hex"),
        new_public.as_str()
    );
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID, SECOND_KEY_ID]));
    assert_joined(&replay);
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert_eq!(machine.public_key_hex, new_public);
    assert_eq!(machine.account, account);
    assert_nothing_stored(&replay);
    assert_no_vector_secrets(&replay, &signin);
}

/// The other computer's registration in `refusals.json`, replayed through the pair
/// builder with the recorded challenge: our pair request and signature equal the
/// recorded bytes, and the 409 `not_first_computer` is read as that code.
#[tokio::test]
async fn flow_two_at_once_other_computer_pair_refusal_matches_bytes() {
    let flow = vector_fixture("flow.json");
    let refusals = vector_fixture("refusals.json");
    let computer = &flow["computers"]["right"];
    let label = s(computer, "name");
    let signin = body(
        vector_case(&flow, "two at once: sign in with the code"),
        "reply",
    );
    let other_first = vector_case(&flow, "two at once: the other computer");
    let pair_challenge = vector_case(&refusals, "two at once: the other computer: pair challenge");
    let pair_refusal = vector_case(&refusals, "two at once: the other computer: pair");

    let sign_in = AppSignIn::from_line(vector_app_line(&signin).as_bytes()).unwrap();
    let signer = vector_machine_signer(computer);
    let public = signer.public_key().unwrap();
    assert_eq!(public, s(&computer["device"], "machine_ed25519_hex"));

    let server = StandIn::new(vec![
        vector_first_step(other_first, other_first),
        vector_pair_step(pair_challenge),
        vector_pair_step(pair_refusal),
    ]);
    let client = server.client();
    let completed = sign_in
        .join(&client, &public, label)
        .await
        .expect("the other computer also gets an answer to the route");
    let flow_id = completed.flow_id().unwrap();
    let run = run_dir();
    let error = pair_login::register(
        &client,
        &pair_login::Rendezvous::new(&server.base).unwrap(),
        &vector_join_proofs(pair_refusal),
        &signer,
        &public,
        label,
        &vector_staged(pair_challenge),
        SignedIn {
            flow_id: &flow_id,
            completed,
        },
        &run.paths,
        &run.registration,
    )
    .await
    .expect_err("the second registration is refused as not the first computer");
    let PairError::Machine(machine::Error::Client(client_error)) = &error else {
        panic!("expected a client refusal, got {error:?}");
    };
    assert!(
        pair_login::not_first_computer(client_error),
        "{client_error}"
    );
    assert_eq!(
        known_refusal(client_error),
        Some("not_first_computer"),
        "not_first_computer is a code this version knows"
    );
    server.finish();
    verify_recorded_machine_sig(pair_challenge, pair_refusal, label);
}

/// A step for `/v1/machine/enroll/first` that checks the shape our program builds (four
/// members, the stdin line's bearer and sign-in context) and serves `case`'s reply.
fn route_reply_to_our_request(case: &Value, stdin_line: &str) -> Step {
    let sent: Value = serde_json::from_str(stdin_line.trim()).unwrap();
    let expected_bearer = s(&sent, "account_jwt").to_owned();
    let expected_context = s(&sent, "signin_context").to_owned();
    recorded_reply_step(case).expect(move |req| {
        assert_eq!(req.bearer(), Some(expected_bearer.as_str()));
        let mut members: Vec<&str> = req
            .body()
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        assert_eq!(
            members,
            ["ed25519_pubkey_hex", "label", "platform", "signin_context"],
            "request to /v1/machine/enroll/first must have exactly these members"
        );
        assert_eq!(s(req.body(), "signin_context"), expected_context.as_str());
        assert_eq!(s(req.body(), "platform"), test_platform());
    })
}

#[tokio::test]
async fn in_process_refusals_from_service_keep_codes_and_request_shape() {
    let refusals = vector_fixture("refusals.json");
    let mut met = 0_usize;
    for case in refusals["cases"].as_array().unwrap() {
        let req = &case["request"];
        if s(req, "path") != "/v1/machine/enroll/first" {
            continue;
        }
        let name = s(case, "name").to_owned();
        let http_status = case["reply"]["status"].as_u64().unwrap() as u16;
        let recorded_code = s(&body(case, "reply"), "error").to_owned();
        let token = s(req, "authorization")
            .strip_prefix("Bearer ")
            .unwrap()
            .to_owned();
        let claims = jwt_payload(&token);
        let account = claims
            .get("sub")
            .and_then(Value::as_str)
            .or_else(|| claims.get("account_id").and_then(Value::as_str));
        let recorded_body = body(case, "request");
        let line = json!({
            "account": account,
            "account_jwt": token,
            "signin_context": recorded_body["signin_context"],
        })
        .to_string();
        let Ok(sign_in) = AppSignIn::from_line(line.as_bytes()) else {
            // A machine token is never sent by the program: it is refused on stdin.
            assert_eq!(name, "machine token instead of the person's");
            assert_eq!(http_status, 401);
            assert_eq!(recorded_code, "auth_failed");
            continue;
        };
        met += 1;
        let public = s(&recorded_body, "ed25519_pubkey_hex").to_owned();
        let label = machine::nfc_name(s(&recorded_body, "label"));
        let expected_body = json!({
            "signin_context": recorded_body["signin_context"],
            "ed25519_pubkey_hex": public,
            "label": label,
            "platform": test_platform(),
        });
        let expected_bearer = token.clone();
        let case_name = name.clone();
        let server = StandIn::new(vec![recorded_reply_step(case).expect(move |req| {
            assert_eq!(req.bearer(), Some(expected_bearer.as_str()));
            assert_eq!(req.body(), &expected_body, "{case_name} request body");
        })]);
        let error = sign_in
            .join_with_wait(&server.client(), &public, &label, |_| async {})
            .await
            .err()
            .expect("a refusal reply is an error");
        assert_eq!(server.requests().len(), 1, "{name}: not repeated");
        server.finish();
        let FirstError::Service(client_error) = error else {
            panic!("{name}: expected service refusal");
        };
        assert_eq!(client_error_status(&client_error), http_status, "{name}");
        assert_eq!(
            known_refusal(&client_error),
            Some(recorded_code.as_str()),
            "{name}"
        );
        if recorded_code == "label_invalid" {
            // The recorded name was decomposed; the program normalizes it to Unicode
            // normalization form C (NFC).
            assert!(s(&recorded_body, "label").contains('\u{301}'));
            assert_eq!(label, "Caf\u{e9} laptop");
        }
    }
    assert_eq!(
        met, 6,
        "six of the seven route refusals have requests the program can send"
    );
}

/// The human sentence `client::refusal_text` gives for a known refusal code of
/// `/v1/machine/enroll/first`.
fn table_sentence(code: &str) -> &'static str {
    match code {
        "account_check_unavailable" => {
            "The account could not be checked right now. Try again later."
        }
        "account_not_active" => "The account is inactive.",
        "approval_unavailable" => {
            "Approval is temporarily unavailable. Try again later."
        }
        "auth_failed" => "Authentication failed.",
        "exchange_disabled" => {
            "The account service signs nobody in at the moment. Try again later."
        }
        "invalid_platform" => "The account service doesn't know this computer's operating system.",
        "invalid_request" => "The request was invalid.",
        "label_invalid" => "The computer name was refused.",
        "not_first_computer" => {
            "The account has or had a computer already, so this one needs a sign-in in the browser."
        }
        "rate_limited" => {
            "The service is receiving too many requests. Try again later."
        }
        "sequence_exhausted" => {
            "An internal counter of the account is used up, and only we can repair it. Write to help@cortexkit.io."
        }
        "signin_context_required" => "This sign-in is too old or can't add a computer. Sign in again.",
        other => panic!("not one of the 12 known route refusals: {other}"),
    }
}

#[test]
fn stream_reports_refusals_from_refusals_json_under_their_codes() {
    let refusals = vector_fixture("refusals.json");
    let flow = vector_fixture("flow.json");
    let fallback_signin = body(
        vector_case(&flow, "one sign-in: sign in with the code"),
        "reply",
    );
    let mut count = 0_usize;
    for case in refusals["cases"].as_array().unwrap() {
        if s(&case["request"], "path") != "/v1/machine/enroll/first" {
            continue;
        }
        let code = s(&body(case, "reply"), "error").to_owned();
        if code == "not_first_computer" {
            continue;
        }
        assert_eq!(refusal_text(&code), Some(table_sentence(&code)), "{code}");
        let http_status = case["reply"]["status"].as_u64().unwrap() as u16;
        let status_text = reqwest::StatusCode::from_u16(http_status)
            .unwrap()
            .to_string();
        let message = format!(
            "account service refused the request ({status_text}). {} [{code}]",
            table_sentence(&code)
        );

        let mut replay = signed_in(PairReplay::new());
        let stdin_line = app_line_for_refusal(case, &fallback_signin);
        replay.app_input = Some(stdin_line.clone());
        let server = StandIn::new(vec![route_reply_to_our_request(case, &stdin_line)]);
        let script = vec![replay.material(&server.base), cancel()];
        replay
            .stream(replay.command(&server.base, script, None))
            .finish(vec![expected_first_refusal(&code, &message)], 1);
        replay.finish_script();
        assert_eq!(server.requests().len(), 1, "{code}: not repeated");
        server.finish();
        assert!(!replay.run.registration.exists());
        assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
        count += 1;
    }
    assert_eq!(count, 6, "all six non-not_first route refusals replayed");
}

#[test]
fn recorded_not_first_computer_from_route_goes_on_in_browser_with_same_key() {
    let flow = vector_fixture("flow.json");
    let refusals = vector_fixture("refusals.json");
    let computer = &flow["computers"]["first"];
    let signin = body(
        vector_case(&flow, "one sign-in: sign in with the code"),
        "reply",
    );
    let nf_case = vector_case(&refusals, "second computer: not the first");
    assert_eq!(s(&body(nf_case, "reply"), "error"), "not_first_computer");

    let mut replay = vector_replay(
        computer,
        "vec-nf-route",
        vector_case(&flow, "one sign-in: pair challenge"),
        vector_case(&flow, "one sign-in: pair"),
        vector_case(&flow, "one sign-in: vault collect challenge"),
        vector_case(&flow, "one sign-in: vault collect"),
    );
    let stdin_line = app_line_for_refusal(nf_case, &signin);
    replay.app_input = Some(stdin_line.clone());
    let account = jwt_account(s(&signin, "account_jwt"));

    let refusal_step = route_reply_to_our_request(nf_case, &stdin_line);
    let fresh = Fresh::build(
        &replay,
        vec![refusal_step],
        true,
        join_steps(&replay),
        account.as_str(),
    );
    let before = vec![replay.material(&fresh.server.base), cancel()];
    // `run_after` checks the `link` and `waiting` lines, and `tail` checks no `refused` line.
    fresh.run_after(
        &replay,
        before,
        joined_script(&replay),
        None,
        vec![done_for(&account)],
        0,
    );
    assert_joined(&replay);
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert_eq!(
        machine.public_key_hex,
        s(&computer["device"], "machine_ed25519_hex")
    );
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
    assert_nothing_stored(&replay);
    assert_no_vector_secrets(&replay, &signin);
}

#[test]
fn recorded_not_first_computer_at_registration_goes_on_in_browser_with_same_key() {
    let flow = vector_fixture("flow.json");
    let refusals = vector_fixture("refusals.json");
    let computer = &flow["computers"]["first"];
    let signin = body(
        vector_case(&flow, "one sign-in: sign in with the code"),
        "reply",
    );
    let asked = vector_case(&flow, "one sign-in: first computer, asked again");
    let pair_nf = vector_case(&refusals, "two at once: the other computer: pair");
    assert_eq!(pair_nf["reply"]["status"], 409);
    assert_eq!(s(&body(pair_nf, "reply"), "error"), "not_first_computer");

    let mut replay = vector_replay(
        computer,
        "vec-nf-pair",
        vector_case(&flow, "one sign-in: pair challenge"),
        vector_case(&flow, "one sign-in: pair"),
        vector_case(&flow, "one sign-in: vault collect challenge"),
        vector_case(&flow, "one sign-in: vault collect"),
    );
    replay.app_input = Some(vector_app_line(&signin));
    let account = jwt_account(s(&signin, "account_jwt"));

    // Our own first registration gets the recorded `not_first_computer` body from `/v1/device/pair`.
    let earlier = vec![
        vector_first_step(asked, asked),
        replay.challenge_step(replay.challenge()),
        replay
            .pair_step()
            .status(409)
            .raw_reply(s(&pair_nf["reply"], "body").to_owned()),
    ];
    let fresh = Fresh::build(
        &replay,
        earlier,
        true,
        join_steps(&replay),
        account.as_str(),
    );
    let before = vec![
        replay.material(&fresh.server.base),
        no_copy(),
        replay.proofs(),
        cancel(),
    ];
    fresh.run_after(
        &replay,
        before,
        joined_script(&replay),
        None,
        vec![done_for(&account)],
        0,
    );
    assert_joined(&replay);
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert_eq!(
        machine.public_key_hex,
        s(&computer["device"], "machine_ed25519_hex")
    );
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
    assert_nothing_stored(&replay);
    assert_no_vector_secrets(&replay, &signin);
}

#[test]
fn every_other_table_code_is_reported_as_the_contract_says() {
    let refusals = vector_fixture("refusals.json");
    assert!(KNOWN_REFUSALS.contains(&"not_first_computer"));

    let cases: Vec<(u16, &str)> = vec![
        (400, "invalid_request"),
        (400, "label_invalid"),
        (400, "invalid_platform"),
        (401, "auth_failed"),
        (403, "signin_context_required"),
        (403, "account_not_active"),
        (403, "account_deleted"),
        (409, "account_deletion_pending"),
        (409, "sequence_exhausted"),
        (429, "rate_limited"),
        (503, "exchange_disabled"),
        (503, "approval_unavailable"),
        (503, "account_check_unavailable"),
    ];
    // `not_first_computer` is the one table code that continues in the browser; it is
    // replayed from both places in the tests above.
    assert_eq!(cases.len(), 13);

    for (http_status, code) in cases {
        let recorded_body = refusals["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|case| body(case, "reply"))
            .find(|reply| reply["error"] == code)
            .map_or_else(|| json!({ "error": code }).to_string(), |v| v.to_string());

        let (message, exit) = match code {
            "account_deleted" => ("This account no longer exists, so this computer didn't join it. To join another account, run `ck account login --pair`.".to_owned(), 5),
            "account_deletion_pending" => (deletion::PENDING_MESSAGE.to_owned(), 6),
            "rate_limited" => (
                "The service is receiving too many requests. Try again in 37 seconds.".to_owned(),
                1,
            ),
            _ => {
                let status_text = reqwest::StatusCode::from_u16(http_status)
                    .unwrap()
                    .to_string();
                assert_eq!(refusal_text(code), Some(table_sentence(code)), "{code}");
                // Each 503 below names its wait, so the sentence names no other time.
                let sentence = table_sentence(code);
                let sentence = sentence
                    .strip_suffix(" Try again later.")
                    .unwrap_or(sentence);
                (
                    format!(
                        "account service refused the request ({status_text}). {sentence} [{code}]"
                    ),
                    1,
                )
            }
        };

        let mut step = first_route().status(http_status).raw_reply(recorded_body);
        let mut line = expected_first_refusal(code, &message);
        // For a 503, longer than the sign-in's remaining five minutes allow: ends at once.
        for (applies, seconds) in [(http_status == 503, 300), (code == "rate_limited", 37)] {
            if applies {
                step = step.header("Retry-After", seconds.to_string());
                line["retry_after_s"] = json!(seconds);
            }
        }
        let keys = refused_first_with(vec![step], line, exit);
        assert_eq!(keys, json!([MACHINE_KEY_ID]), "{code}");
    }
}

fn expected_first_refusal(code: &str, message: &str) -> Value {
    let event = refused(code, message);
    let (cause, group) = match code {
        "label_invalid" => ("invalid_machine_name", "input"),
        "signin_context_required" => ("signin_context_required", "sign_in"),
        "account_deleted" => ("account_deleted", "sign_in"),
        "account_deletion_pending" => ("account_deletion_pending", "wait"),
        "rate_limited" => ("rate_limited", "wait"),
        _ => return event,
    };
    caused(event, cause, group, None)
}

#[test]
fn a_429_is_not_repeated_and_says_when_to_try_again() {
    assert_eq!(
        refusal_text("rate_limited"),
        Some(table_sentence("rate_limited"))
    );
    // With `Retry-After`, the refusal's sentence names the server's delay, and an app gets the
    // seconds as a member.
    let mut line = expected_first_refusal(
        "rate_limited",
        "The service is receiving too many requests. Try again in 37 seconds.",
    );
    line["retry_after_s"] = json!(37);
    let keys = refused_first_with(
        vec![first_route()
            .refusal(429, "rate_limited")
            .header("Retry-After", "37")],
        line,
        1,
    );
    assert_eq!(keys, json!([MACHINE_KEY_ID]));
    // Without `Retry-After`, it still points at the delay the server reports.
    let keys = refused_first_with(
        vec![first_route().refusal(429, "rate_limited")],
        expected_first_refusal("rate_limited", table_sentence("rate_limited")),
        1,
    );
    assert_eq!(keys, json!([MACHINE_KEY_ID]));
}

#[tokio::test]
async fn a_503_retry_after_sets_each_wait_before_the_repeat() {
    let flow = vector_fixture("flow.json");
    let asked = vector_case(&flow, "one sign-in: first computer, asked again");
    let signin = body(
        vector_case(&flow, "one sign-in: sign in with the code"),
        "reply",
    );
    let sign_in = AppSignIn::from_line(vector_app_line(&signin).as_bytes()).unwrap();
    let public = s(&body(asked, "request"), "ed25519_pubkey_hex").to_owned();
    let label = s(&body(asked, "request"), "label").to_owned();
    let asked_att_claims = jwt_payload(s(&body(asked, "reply"), "attestation"));

    for code in [
        "exchange_disabled",
        "approval_unavailable",
        "account_check_unavailable",
    ] {
        let server = StandIn::new(vec![
            first_route().refusal(503, code).header("Retry-After", "45"),
            first_route().refusal(503, code).header("Retry-After", "7"),
            recorded_reply_step(asked),
        ]);
        let waits = RefCell::new(Vec::new());
        let completed = sign_in
            .join_with_wait(&server.client(), &public, &label, |delay| {
                waits.borrow_mut().push(delay);
                async {}
            })
            .await
            .unwrap_or_else(|error| panic!("{code} must be retried: {error}"));
        assert_eq!(completed.flow_id().unwrap(), s(&asked_att_claims, "flow"));
        assert_eq!(
            &*waits.borrow(),
            &[Duration::from_secs(45), Duration::from_secs(7)],
            "{code} repeats after Retry-After, not the fixed 1, 2, 4 seconds"
        );
        let requests = server.requests();
        server.finish();
        assert_eq!(requests.len(), 3);
        for repeat in &requests[1..] {
            assert_eq!(repeat.raw_body, requests[0].raw_body);
            assert_eq!(repeat.bearer(), requests[0].bearer());
        }
    }
}

#[tokio::test]
async fn a_503_retry_after_needs_30_seconds_left_after_the_wait() {
    let flow = vector_fixture("flow.json");
    let asked = vector_case(&flow, "one sign-in: first computer, asked again");
    let signin = body(
        vector_case(&flow, "one sign-in: sign in with the code"),
        "reply",
    );
    let line = vector_app_line(&signin);
    let public = s(&body(asked, "request"), "ed25519_pubkey_hex").to_owned();
    let label = s(&body(asked, "request"), "label").to_owned();

    // (age of sign-in, Retry-After seconds, whether the repeat may be sent); the cases
    // leave 2 seconds of margin so milliseconds since reading stdin never decide them.
    for (age_secs, retry_secs, repeats) in [
        (0, 268, true),   // about 32 s left after waiting
        (0, 272, false),  // about 28 s left
        (240, 28, true),  // about 32 s left
        (240, 32, false), // about 28 s left
        (275, 2, false),  // already less than 30 s left before any wait
    ] {
        let mut steps = vec![first_route()
            .refusal(503, "account_check_unavailable")
            .header("Retry-After", retry_secs.to_string())];
        if repeats {
            steps.push(recorded_reply_step(asked));
        }
        let server = StandIn::new(steps);
        let sign_in = AppSignIn::from_line(line.as_bytes())
            .unwrap()
            .aged(Duration::from_secs(age_secs));
        let waits = RefCell::new(Vec::new());
        let result = sign_in
            .join_with_wait(&server.client(), &public, &label, |delay| {
                waits.borrow_mut().push(delay);
                async {}
            })
            .await;
        let waits = waits.into_inner();
        let request_count = server.requests().len();
        server.finish();

        if repeats {
            result.expect("enough of the sign-in remains after the Retry-After wait");
            assert_eq!(waits, vec![Duration::from_secs(retry_secs)]);
            assert_eq!(request_count, 2);
        } else {
            let error = result.err().expect("too little of the sign-in remains");
            let FirstError::Service(client_error) = error else {
                panic!("expected service refusal");
            };
            assert_eq!(client_error_status(&client_error), 503);
            assert_eq!(
                known_refusal(&client_error),
                Some("account_check_unavailable"),
                "ends with the refusal itself"
            );
            assert!(
                waits.is_empty(),
                "must not sleep when it will not repeat: {waits:?}"
            );
            assert_eq!(request_count, 1, "no repeat is sent");
        }
    }
}
