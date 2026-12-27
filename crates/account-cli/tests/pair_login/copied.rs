//! Right before the challenge of a new pair, Connected Devices says which copy of this computer
//! it runs in, and only that one request passes it on. The answers of `ck callosum join copy` are
//! recorded in `fixtures/join-copy-v1`.

use super::account_key::callosum_calls;
use super::start_again::{join_steps, save_lost_request, vault_keys};
use super::*;
use crate::support::standin::Request;
use cortexkit_account_cli::pair_login::PairError;
use std::path::Path;

const CASES: &str = include_str!("../fixtures/join-copy-v1/cases.json");
const CHALLENGE: &str = "/v1/device/pair/challenge";
const REGISTRATION: &str = "/v1/device/pair";
const REPLACED: &str = "Another computer has taken this one's place. CortexKit still runs here. To stop it, run `ck stack stop`.";
const UNREADABLE: &str = "Connected Devices returned a reply this command cannot read";
const OLD_HELPER: &str = "ck-callosum: unknown join step 'copy'\n";

fn recording(name: &str) -> Value {
    let cases: Vec<Value> = serde_json::from_str(CASES).unwrap();
    assert_eq!(cases.len(), 3);
    cases.into_iter().find(|case| case["name"] == name).unwrap()
}

/// The recorded answer `name`, byte for byte.
fn recorded(name: &str) -> Value {
    json!({"step": "copy", "input": null, "recorded": recording(name)})
}

fn answer(exit: i32, stdout: &str, stderr: &str) -> Value {
    json!({"step": "copy", "input": null,
        "recorded": {"exit": exit, "stdout": stdout, "stderr": stderr}})
}

/// The header value in the recorded answer.
fn recorded_copy() -> String {
    let reply: Value = serde_json::from_str(s(&recording("with_facts"), "stdout")).unwrap();
    s(&reply, "device_copy").to_owned()
}

fn joined_script(replay: &PairReplay, copy: Value) -> Vec<Value> {
    vec![
        copy,
        replay.proofs(),
        replay.adopt(),
        replay.status("active"),
    ]
}

/// Signs in with the browser and returns every request that the service saw. Connected Devices
/// is asked for its material and then for exactly the steps of `script`.
fn run(
    replay: &PairReplay,
    fresh: &Fresh,
    script: Vec<Value>,
    tail: Vec<Value>,
    exit: i32,
) -> Vec<Request> {
    let mut all = vec![replay.material(&fresh.server.base)];
    all.extend(script);
    let expected: Vec<Value> = all
        .iter()
        .map(|step| json!(["callosum", "join", step["step"]]))
        .collect();
    let mut stream = replay.stream(replay.command(&fresh.server.base, all, Some(ACCOUNT)));
    fresh.hand_back(&stream);
    stream.finish(tail, exit);
    replay.finish_script();
    // A step that failed in the stand-in, because nobody expected it, is in this list too.
    assert_eq!(callosum_calls(replay), expected);
    assert_no_copy_stored(replay.run._dir.path());
    fresh.server.requests()
}

fn assert_no_copy_stored(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_no_copy_stored(&path);
        } else if fs::metadata(&path).unwrap().len() < 1024 * 1024 {
            assert_no_copy(&String::from_utf8_lossy(&fs::read(&path).unwrap()));
        }
    }
}

/// The one challenge has the header `copy`, and no request says anything else about a copy.
fn assert_only_the_challenge_has(requests: &[Request], copy: Option<&str>) {
    let challenges = requests.iter().filter(|r| r.path == CHALLENGE).count();
    assert_eq!(challenges, 1);
    for request in requests {
        let expected = copy.filter(|_| request.path == CHALLENGE);
        assert_eq!(request.header("CK-Device-Copy"), expected);
        let sent = (request.headers.iter()).filter(|(_, value)| value.contains(COPY_ID));
        assert_eq!(sent.count(), usize::from(expected.is_some()));
        assert_no_copy(&request.raw_body);
        assert_no_copy(request.query.as_deref().unwrap_or_default());
    }
}

fn no_registration(replay: &PairReplay) -> bool {
    enrollment_state::load_registration(&replay.run.registration)
        .unwrap()
        .is_none()
}

#[test]
fn each_recorded_answer_joins_and_only_the_challenge_names_the_copy() {
    let mut bodies = Vec::new();
    for (name, copy) in [
        ("with_facts", Some(recorded_copy())),
        ("without_facts", None),
        ("older_version", None),
    ] {
        let mut replay = PairReplay::new();
        replay.active = true;
        replay.copy.clone_from(&copy);
        let fresh = Fresh::new(&replay, true, join_steps(&replay));
        let script = joined_script(&replay, recorded(name));
        let requests = run(&replay, &fresh, script, vec![done()], 0);
        fresh.server.finish();
        assert_only_the_challenge_has(&requests, copy.as_deref());
        // Neither the question nor the signed answer depends on the copy.
        let sent = |path: &str| {
            let request = requests.iter().find(|r| r.path == path).unwrap();
            request.raw_body.clone()
        };
        bodies.push((sent(CHALLENGE), sent(REGISTRATION)));
    }
    assert!(bodies.iter().all(|pair| *pair == bodies[0]));
}

/// The smallest and the largest time go to the service as they are.
#[test]
fn the_ends_of_the_time_are_passed_on_unchanged() {
    for time in ["0", "999999999999999"] {
        let mut replay = PairReplay::new();
        let copy = format!("v1 {COPY_ID} {time}");
        replay.copy = Some(copy.clone());
        let steps = vec![
            replay.challenge_step(replay.challenge()),
            replay.pair_step().refusal(401, "auth_failed"),
        ];
        let fresh = Fresh::new(&replay, true, steps);
        let reply = format!("{}\n", json!({ "device_copy": copy }));
        let requests = run(
            &replay,
            &fresh,
            vec![answer(0, &reply, ""), replay.proofs(), cancel()],
            vec![refused("service_refused", "account service refused the request (401 Unauthorized). Authentication failed. [auth_failed]")],
            1,
        );
        fresh.server.finish();
        assert_only_the_challenge_has(&requests, Some(&copy));
    }
}

/// The run ends with `event` after the sign-in, and the service was never asked for a challenge.
fn stops_before_the_challenge(copy: Value, event: Value, exit: i32) {
    let shown = copy.to_string();
    let replay = PairReplay::new();
    let fresh = Fresh::new(&replay, true, vec![]);
    let requests = run(&replay, &fresh, vec![copy, cancel()], vec![event], exit);
    fresh.server.finish();
    let last = requests.last().unwrap();
    assert_eq!(last.path, "/v1/machine/complete", "{shown}");
    assert!(requests
        .iter()
        .all(|request| request.header("CK-Device-Copy").is_none()));
    assert!(no_registration(&replay), "{shown}");
    assert!(!replay.run.paths.machine.exists(), "{shown}");
}

#[test]
fn an_answer_in_another_form_stops_before_the_challenge() {
    let good = recorded_copy();
    let upper = good.replace(COPY_ID, &COPY_ID.to_uppercase());
    let mut replies = vec![
        String::new(),
        "null".into(),
        "[]".into(),
        "not JSON".into(),
        json!([good]).to_string(),
        json!(good).to_string(),
        r#"{"device_copy":null}"#.into(),
        json!({ "device_copy": [good] }).to_string(),
        json!({"device_copy": good, "device_id": COPY_ID}).to_string(),
        json!({ "device_id": COPY_ID }).to_string(),
        format!(r#"{{"device_copy":"{good}","device_copy":"{good}"}}"#),
        format!(r#"{{"device_copy":"{good}"}}{{}}"#),
    ];
    for value in [
        upper,
        format!("{good}\n"),
        format!(" {good}"),
        good.replace("v1", "v2"),
        format!("v1 {COPY_ID} 01"),
        format!("v1 {COPY_ID} 1000000000000000"),
        format!("v1 {COPY_ID}"),
    ] {
        replies.push(json!({ "device_copy": value }).to_string());
    }
    for reply in replies {
        stops_before_the_challenge(
            answer(0, &format!("{reply}\n"), ""),
            refused("connected_devices_invalid", UNREADABLE),
            1,
        );
    }
}

/// Only the exact refusal of a Connected Devices that doesn't know the step means that the
/// sign-in can go on without the header.
#[test]
fn a_failure_that_only_resembles_an_old_connected_devices_stops_before_the_challenge() {
    for (exit, stdout, stderr) in [
        (1, "", ""),
        (1, "", "ck-callosum: unknown join step"),
        (1, "", "ck-callosum: unknown join step 'copy' \n"),
        (1, "", " ck-callosum: unknown join step 'copy'\n"),
        (1, "", "ck-callosum: unknown join step 'copies'\n"),
        (1, "", "\nck-callosum: unknown join step 'copy'\n"),
        (1, "", "warning\nck-callosum: unknown join step 'copy'\n"),
        (1, "{}\n", OLD_HELPER),
        (1, "\n", OLD_HELPER),
        (2, "", OLD_HELPER),
        (101, "", OLD_HELPER),
    ] {
        stops_before_the_challenge(
            answer(exit, stdout, stderr),
            caused(
                refused("connected_devices_unavailable", "Connected Devices is not available right now (not_started): ck callosum ended unexpectedly"),
                "connected_devices_unavailable",
                "wait",
                None,
            ),
            4,
        );
    }
}

#[test]
fn a_refusal_of_connected_devices_stops_before_the_challenge() {
    let reply = |code: &str| format!("{}\n", json!({"error": {"code": code, "message": COPY_ID}}));
    for (exit, stdout, event, ends) in [
        (
            3,
            reply("device_removed"),
            refused("connected_devices_refused", "Connected Devices refused this step (device_removed): This device was removed"),
            3,
        ),
        // The same as for a refused `join material`.
        (
            3,
            reply("already_joined"),
            refused("connected_devices_refused", &PairError::AlreadyJoined { account: None }.to_string()),
            3,
        ),
        (
            4,
            reply("not_running"),
            caused(
                refused("connected_devices_unavailable", "Connected Devices is not available right now (not_running): Connected Devices is not running."),
                "connected_devices_unavailable",
                "wait",
                None,
            ),
            4,
        ),
        // Even an exit code that means a refusal needs the reply that belongs to it.
        (3, "{}\n".into(), refused("connected_devices_invalid", UNREADABLE), 1),
        (4, "{}\n".into(), refused("connected_devices_invalid", UNREADABLE), 1),
    ] {
        stops_before_the_challenge(answer(exit, &stdout, OLD_HELPER), event, ends);
    }
}

/// The keys that Connected Devices staged stay, and so does an earlier request that the account
/// may have.
#[test]
fn a_replaced_computer_stops_at_the_challenge_and_keeps_its_join() {
    for earlier in [false, true] {
        let mut replay = PairReplay::new();
        replay.copy = Some(recorded_copy());
        let refusal = replay
            .challenge_step(Value::Null)
            .refusal(409, "device_replaced")
            .header("Retry-After", "30");
        let fresh = Fresh::new(&replay, true, vec![refusal]);
        if earlier {
            // Too old to be sent again, so the run signs in anew beside it.
            save_lost_request(&replay, &fresh.server.base, 0);
        }
        let saved = || fs::read(&replay.run.registration).ok();
        let machine = || fs::read(&replay.run.paths.machine).ok();
        let before = (saved(), machine());
        assert_eq!(before.0.is_some(), earlier);
        let requests = run(
            &replay,
            &fresh,
            vec![recorded("with_facts")],
            vec![refused("connected_devices_refused", REPLACED)],
            3,
        );
        fresh.server.finish();
        assert_eq!(requests.last().unwrap().path, CHALLENGE);
        assert_only_the_challenge_has(&requests, replay.copy.as_deref());
        assert_eq!((saved(), machine()), before);
        assert!(!replay.run.paths.enrollment.exists());
        assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
    }
}

#[test]
fn the_terminal_explains_that_the_replaced_copy_is_still_running() {
    let mut replay = PairReplay::new();
    replay.copy = Some(recorded_copy());
    let refusal = replay.challenge_step(json!({
        "error": "device_replaced",
        "replaced_by": {"at_ms": "1800000060000", "same_key": true}
    }));
    let asked = Asked {
        pair: true,
        paste: true,
    };
    let fresh = Fresh::build_mode(
        &replay,
        vec![],
        true,
        vec![refusal.status(409)],
        ACCOUNT,
        asked,
    );
    let script = vec![replay.material(&fresh.server.base), recorded("with_facts")];
    let output = super::account_key::run_for_a_person(&replay, &fresh, script);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    assert_eq!(stderr.trim_end(), format!("ck account: {REPLACED}"));
    assert_no_copy(&String::from_utf8_lossy(&output.stdout));
    assert_eq!(
        callosum_calls(&replay),
        [
            json!(["callosum", "join", "material"]),
            json!(["callosum", "join", "copy"]),
        ]
    );
    assert!(no_registration(&replay));
    assert_only_the_challenge_has(&fresh.server.requests(), replay.copy.as_deref());
    fresh.server.finish();
}

#[test]
fn another_refusal_of_the_challenge_still_drops_the_join() {
    let unknown = "This version of ck account doesn't know the reason.";
    for (status, code, shown) in [
        (403, "device_replaced", "403 Forbidden"),
        (410, "device_replaced", "410 Gone"),
        (503, "device_replaced", "503 Service Unavailable"),
        (409, "device_removed", "409 Conflict"),
        (409, "device_replaced_twice", "409 Conflict"),
    ] {
        let mut replay = PairReplay::new();
        replay.copy = Some(recorded_copy());
        let refusal = replay.challenge_step(Value::Null).refusal(status, code);
        let fresh = Fresh::new(&replay, true, vec![refusal]);
        let message = format!("account service refused the request ({shown}). {unknown} [{code}]");
        run(
            &replay,
            &fresh,
            vec![recorded("with_facts"), cancel()],
            vec![refused("service_refused", &message)],
            1,
        );
        fresh.server.finish();
        assert!(no_registration(&replay));
    }
}

/// The registration never reads the header, so there the same code is one that nobody expects,
/// and the request may have arrived.
#[test]
fn the_same_code_at_the_registration_keeps_the_request() {
    let mut replay = PairReplay::new();
    replay.copy = Some(recorded_copy());
    let steps = vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step().refusal(409, "device_replaced"),
    ];
    let fresh = Fresh::new(&replay, true, steps);
    let requests = run(
        &replay,
        &fresh,
        vec![recorded("with_facts"), replay.proofs()],
        vec![caused(
            refused("pair_reply_unconfirmed", "This computer's join request is kept, because the answer to it could not be understood. account service refused the request (409 Conflict). This version of ck account doesn't know the reason. [device_replaced] Run `ck account login --pair` again to retry it."),
            "pair_reply_unconfirmed",
            "connection",
            "unknown",
        )],
        1,
    );
    fresh.server.finish();
    assert_only_the_challenge_has(&requests, replay.copy.as_deref());
    assert!(!no_registration(&replay));
}

/// A repeat has the saved bytes and nothing about a copy, and Connected Devices isn't asked.
#[test]
fn a_lost_registration_is_repeated_without_asking_for_the_copy_again() {
    let mut replay = PairReplay::new();
    replay.active = true;
    replay.copy = Some(recorded_copy());
    let mut steps = vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step().disconnect(),
        replay.pair_step().disconnect(),
        replay.pair_step(),
    ];
    steps.extend(replay.collect_steps());
    let fresh = Fresh::new(&replay, true, steps);
    run(
        &replay,
        &fresh,
        vec![recorded("with_facts"), replay.proofs()],
        vec![caused(
            refused("pair_reply_lost", &PairError::ReplyLost.to_string()),
            "pair_reply_unconfirmed",
            "connection",
            "unknown",
        )],
        1,
    );
    let saved = enrollment_state::load_registration(&replay.run.registration)
        .unwrap()
        .unwrap();
    let script = vec![replay.adopt(), replay.status("active")];
    Stream::start(&mut replay.command(&fresh.server.base, script, None))
        .finish(vec![json!({"event": "resumed"}), done()], 0);
    replay.finish_script();
    let asked = callosum_calls(&replay);
    let copy = json!(["callosum", "join", "copy"]);
    assert_eq!(asked.iter().filter(|call| **call == copy).count(), 1);
    let requests = fresh.server.requests();
    fresh.server.finish();
    assert_only_the_challenge_has(&requests, replay.copy.as_deref());
    let sent: Vec<_> = requests.iter().filter(|r| r.path == REGISTRATION).collect();
    assert_eq!(sent.len(), 3);
    assert!(sent.iter().all(|request| request.raw_body == *saved.body));
}
