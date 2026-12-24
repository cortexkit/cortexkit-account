//! `--signed-in`: the app's sign-in adds the account's first computer without a browser.
//! The runs that apps test against are recorded in `fixtures/login-pair-signed-in-v1`.

use super::start_again::{
    assert_joined, join_steps, key_taken_text, refused_join, resumed, vault_keys, with_two_keys,
    SECOND_KEY_ID,
};
use super::*;
use cortexkit_account_cli::device_transcript::PairApprovalFingerprint;
use std::path::Path;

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
    let mut script = vec![replay.proofs(), replay.adopt()];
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
        vec![refused("account_mismatch", &message)],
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
    let replay = signed_in(with_two_keys(MACHINE_KEY_ID));
    let server = StandIn::new(steps);
    let script = vec![replay.material(&server.base), cancel()];
    replay
        .stream(replay.command(&server.base, script, None))
        .finish(vec![refused(code, message)], exit);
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
    let unavailable = || first_route().refusal(503, "authentication_unavailable");
    refused_first((0..4).map(|_| unavailable()).collect(), "authentication_unavailable",
        "account service refused the request (503 Service Unavailable). Authentication is temporarily unavailable. [authentication_unavailable]", 1);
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
        (first_route().status(429).raw_reply(cooldown.to_string()), "enrollment_cooldown",
            "An earlier request to join this computer was cancelled or declined on another device. The account accepts a new one in 5 hours. Run the same command again then.", 1),
        (first_route().refusal(403, "account_deleted"), "account_deleted", deletion::DELETED_MESSAGE, 5),
    ] {
        let keys = refused_first(vec![step], code, message, exit);
        assert_eq!(keys, json!([MACHINE_KEY_ID]), "{code}");
    }
    let taken = first_route().refusal(409, "key_already_enrolled");
    let message = key_taken_text("ck account login --pair");
    assert_eq!(
        refused_first(vec![taken], "key_already_enrolled", &message, 1),
        json!([MACHINE_KEY_ID, SECOND_KEY_ID]),
        "the next sign-in has a new key"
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
    refuses_input(
        &app_line(ACCOUNT, OTHER_ACCOUNT),
        false,
        recorded("other-account.jsonl", ""),
    );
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
    let challenge = json!({"purpose": "worker_token", "account": ACCOUNT, "key_id": key_id,
        "aud": machine::ACCOUNT_AUD});
    let challenge = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(challenge.to_string()),
        URL_SAFE_NO_PAD.encode([2; 32])
    );
    steps.push(Step::new(
        "POST",
        "/v1/machine/token/challenge",
        json!({"challenge": challenge, "expires_at_ms": machine::now_ms() + 60_000}),
    ));
    steps.push(Step::new(
        "POST",
        "/v1/machine/token",
        json!({"jwt": "worker.account.jwt"}),
    ));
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
        .stream(replay.command(&server.base, vec![], None))
        .finish(vec![done()], 0);
    server.finish();
}
