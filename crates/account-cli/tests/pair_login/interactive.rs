//! `ck account login --pair` in a terminal, without --json, asks the same two
//! questions as a plain login, after any earlier request is resumed and before
//! Connected Devices stages anything. `--pair --json` never asks.

use super::*;
use std::process::Output;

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
    fs::write(replay.script_path(), json!(steps).to_string()).unwrap();
    let mut child = replay
        .cli(base)
        .args(["login", "--pair"])
        .env(
            "CK_ACCOUNT_TEST_SYSTEM_NAME",
            s(replay.replay.computer(), "name"),
        )
        .env("CK_BIN", &replay.ck)
        .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
        .env(
            "CK_ACCOUNT_TEST_BROWSER_LOG",
            replay.run._dir.path().join("browser.log"),
        )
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
    child.wait_with_output().unwrap()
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
    let script = vec![join_error(
        "material",
        json!({"machine_key_id": MACHINE_KEY_ID}),
        4,
        "blocked",
        "fixture refusal",
    )];
    // Every stdout line must be a JSON event, so a question would fail the stream.
    Stream::start(
        replay
            .command(&server.base, script, Some(ACCOUNT))
            .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1"),
    )
    .finish(
        vec![refused(
            "connected_devices_unavailable",
            "Connected Devices is not available right now (blocked): It may still be starting. Try again in a minute.",
        )],
        4,
    );
    replay.finish_script();
    server.finish();
}
