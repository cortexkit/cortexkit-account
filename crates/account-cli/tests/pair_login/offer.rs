//! A plain terminal login can opt into the same pairing flow as `--pair`.

use super::account_key::{callosum_calls, key_added, keys_step};
use super::*;
use cortexkit_account_cli::pair_login::PairError;

const OFFER: &str = "Also connect this computer to your other devices? [Y/n]";
const HINT: &str = "To connect this computer to your other devices with one sign-in";
const OTHER_DEVICE: &str =
    "Open it on this computer. On another device, press Ctrl-C and add `--paste`.";

fn command(replay: &PairReplay, base: &str, steps: Vec<Value>, terminal: bool) -> Command {
    fs::write(replay.script_path(), json!(steps).to_string()).unwrap();
    let mut command = replay.cli(base);
    command
        .args(["login", "--method", replay.method, "--account", ACCOUNT])
        .env(
            "CK_ACCOUNT_TEST_SYSTEM_NAME",
            s(replay.replay.computer(), "name"),
        )
        .env("DISPLAY", ":0")
        .env(
            "CK_ACCOUNT_TEST_BROWSER_LOG",
            replay.run._dir.path().join("browser.log"),
        )
        .env_remove("CK_ACCOUNT_TEST_ASSUME_TTY");
    if terminal {
        command.env("CK_ACCOUNT_TEST_ASSUME_TTY", "1");
    }
    command
}

fn with_input(mut command: Command, input: &str, exit: i32) -> String {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = finished(child);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn plain(replay: &PairReplay, paste: bool) -> Fresh {
    Fresh::build_mode(
        replay,
        vec![],
        true,
        vec![keys_step(replay, key_added())],
        ACCOUNT,
        Asked { pair: false, paste },
    )
}

fn status_none() -> Value {
    step("status", Value::Null, json!({"state": "none"}))
}

fn calls(replay: &PairReplay, steps: &[&str]) {
    let expected: Vec<_> = steps
        .iter()
        .map(|step| json!(["callosum", "join", step]))
        .collect();
    if expected.is_empty() {
        assert!(!replay.run._dir.path().join("callosum-called").exists());
    } else {
        assert_eq!(callosum_calls(replay), expected);
    }
}

#[test]
fn enter_or_yes_pairs_with_one_sign_in_including_email() {
    for (method, answer) in [("github", ""), ("email", "yes")] {
        let replay = PairReplay::with_method(method);
        let fresh = Fresh::build_mode(
            &replay,
            vec![],
            true,
            start_again::join_steps(&replay),
            ACCOUNT,
            Asked {
                pair: true,
                paste: true,
            },
        );
        let mut command = command(
            &replay,
            &fresh.server.base,
            vec![
                status_none(),
                replay.material(&fresh.server.base),
                permissions::supported_probe(),
                permissions::confirm(0),
                no_copy(),
                replay.proofs(),
                replay.adopt(),
                replay.status("pending"),
                replay.status("active"),
            ],
            true,
        );
        command.arg("--paste");
        let stdout = with_input(
            command,
            &format!("{answer}\n{}\n", fresh.completion_code),
            0,
        );
        assert_eq!(stdout.matches(OFFER).count(), 1);
        assert_eq!(stdout.matches("Verify it's you").count(), 1);
        assert_eq!(permissions::probe_count(&replay), 1);
        assert!(stdout.find(OFFER).unwrap() < stdout.find("Open this page in a browser:").unwrap());
        assert!(!stdout.contains(HINT) && !stdout.contains(OTHER_DEVICE));
        assert!(Machine::load(&replay.run.paths.machine)
            .unwrap()
            .key_id
            .is_some());
        assert_eq!(
            fresh
                .server
                .requests()
                .iter()
                .filter(|r| r.path == "/v1/machine/enroll/start")
                .count(),
            1
        );
        replay.finish_script();
        fresh.server.finish();
    }
}

#[test]
fn answering_no_signs_in_without_staging_or_repeating_the_hint() {
    let replay = PairReplay::new();
    let fresh = plain(&replay, true);
    let mut command = command(&replay, &fresh.server.base, vec![status_none()], true);
    command.arg("--paste");
    let stdout = with_input(command, &format!("no\n{}\n", fresh.completion_code), 0);
    assert_eq!(stdout.matches(OFFER).count(), 1);
    assert!(!stdout.contains(HINT));
    assert!(!stdout.contains(OTHER_DEVICE));
    calls(&replay, &["status"]);
    replay.finish_script();
    fresh.server.finish();
}

#[test]
fn end_of_input_at_the_offer_signs_in_plain_and_keeps_the_hint() {
    let replay = PairReplay::new();
    let fresh = plain(&replay, false);
    let mut command = command(&replay, &fresh.server.base, vec![status_none()], true);
    command.arg("--no-browser");
    let mut stream = Stream::start(&mut command);
    drop(stream.child.stdin.take());
    let mut stdout = connect::shown_until(&stream, "Waiting for you to approve");
    fresh.return_code();
    assert_eq!(wait_for_exit(&mut stream.child).code(), Some(0), "{stdout}");
    stdout.extend(stream.lines.iter());
    assert_eq!(stdout.matches(OFFER).count(), 1);
    assert!(stdout.lines().last().unwrap().starts_with(HINT), "{stdout}");
    calls(&replay, &["status"]);
    replay.finish_script();
    fresh.server.finish();
}

#[test]
fn piped_input_and_no_pair_skip_even_the_status_probe() {
    for (terminal, opted_out) in [(false, false), (true, true)] {
        let replay = PairReplay::new();
        let fresh = plain(&replay, true);
        let mut command = command(&replay, &fresh.server.base, vec![status_none()], terminal);
        command.arg("--paste");
        if opted_out {
            command.arg("--no-pair");
        }
        let stdout = with_input(command, &format!("{}\n", fresh.completion_code), 0);
        assert!(!stdout.contains(OFFER));
        assert_eq!(stdout.contains(HINT), terminal);
        calls(&replay, &[]);
        fresh.server.finish();
    }
}

#[test]
fn pair_and_no_pair_together_are_a_usage_error() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    let mut command = command(&replay, &server.base, vec![], true);
    let output = output_of(command.args(["--pair", "--no-pair"]));
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with"));
    calls(&replay, &[]);
    server.finish();
}

#[test]
fn missing_slow_or_already_connected_devices_does_not_trigger_the_offer() {
    for condition in ["missing", "slow", "active", "pending"] {
        let replay = PairReplay::new();
        let fresh = plain(&replay, true);
        let steps = match condition {
            "missing" => vec![],
            "slow" => {
                let mut status = status_none();
                status["no_reply"] = json!(true);
                vec![status]
            }
            state => vec![replay.status(state)],
        };
        let mut command = command(&replay, &fresh.server.base, steps, true);
        command.arg("--paste");
        if condition == "missing" {
            command.env("CK_BIN", replay.run._dir.path().join("missing"));
        }
        let before = Instant::now();
        let stdout = with_input(command, &format!("{}\n", fresh.completion_code), 0);
        if condition == "slow" {
            // The helper would take 30 seconds; let the command time it out, not the test.
            assert!(before.elapsed() < Duration::from_secs(10));
            assert!(!replay
                .run
                ._dir
                .path()
                .join("waited-without-a-limit")
                .exists());
        }
        assert!(!stdout.contains(OFFER), "{condition}: {stdout}");
        assert!(stdout.contains(HINT));
        calls(
            &replay,
            if condition == "missing" {
                &[]
            } else {
                &["status"]
            },
        );
        replay.finish_script();
        fresh.server.finish();
    }
}

#[test]
fn a_plain_login_resumes_a_saved_pair_without_an_offer_or_a_browser() {
    let replay = PairReplay::new();
    let mut steps = vec![replay.pending_poll()];
    steps.extend(replay.collect_steps());
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    let command = command(
        &replay,
        &server.base,
        vec![
            replay.adopt(),
            replay.status("pending"),
            replay.status("active"),
        ],
        true,
    );
    let stdout = with_input(command, "", 0);
    assert!(!stdout.contains(OFFER));
    assert!(!replay.run._dir.path().join("browser.log").exists());
    calls(&replay, &["adopt", "status", "status"]);
    replay.finish_script();
    server.finish();
}

#[test]
fn a_plain_login_does_not_offer_pairing_after_dropping_an_earlier_request() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![
        start_again::repeat().refusal(401, "auth_failed"),
        Step::new("POST", "/v1/machine/enroll/start", Value::Null)
            .expect(|request| assert!(request.body().get("pair").is_none()))
            .refusal(503, "authentication_unavailable"),
    ]);
    start_again::save_lost_request(
        &replay,
        &server.base,
        start_again::after_the_challenge_expired(),
    );
    let mut script = drops_keys();
    // An extra Connected Devices status probe would say pairing is available.
    script.push(status_none());
    let mut command = command(&replay, &server.base, script, true);
    command.arg("--paste");
    let stdout = with_input(command, "no\n", 1);
    assert!(stdout.contains("Starting a new sign-in."), "{stdout}");
    assert!(!stdout.contains(OFFER), "{stdout}");
    assert!(!replay.run.registration.exists());
    calls(&replay, &["status", "cancel"]);
    server.finish();
}

#[test]
fn json_pair_login_never_asks_even_at_a_terminal() {
    let mut replay = PairReplay::new();
    replay.active = true;
    let fresh = Fresh::new(&replay, true, start_again::join_steps(&replay));
    let mut command = command(
        &replay,
        &fresh.server.base,
        vec![
            replay.material(&fresh.server.base),
            no_copy(),
            replay.proofs(),
            replay.adopt(),
            replay.status("active"),
        ],
        true,
    );
    command.args(["--pair", "--json"]);
    let mut stream = Stream::start(&mut command);
    fresh.hand_back(&stream); // Exact JSON lines: no prompt or device advice can precede them.
    stream.finish(vec![done()], 0);
    calls(&replay, &["material", "copy", "proofs", "adopt", "status"]);
    replay.finish_script();
    fresh.server.finish();
}

#[test]
fn if_pairing_cannot_start_login_releases_staged_keys_and_continues_plain() {
    let replay = PairReplay::new();
    let fresh = plain(&replay, true);
    // Not trusted, so the pair cannot start even though it staged its keys.
    let material = replay.material("https://example.test/");
    let mut command = command(
        &replay,
        &fresh.server.base,
        vec![status_none(), material, cancel()],
        true,
    );
    command.arg("--paste");
    let stdout = with_input(command, &format!("yes\n{}\n", fresh.completion_code), 0);
    let reason = format!(
        "{} Continuing without Connected Devices.",
        PairError::UntrustedRendezvous
    );
    assert_eq!(stdout.matches(&reason).count(), 1);
    assert!(stdout.find(&reason).unwrap() < stdout.find("Open this page in a browser:").unwrap());
    assert!(!stdout.contains(HINT));
    calls(&replay, &["status", "material", "cancel"]);
    replay.finish_script();
    fresh.server.finish();
}

#[test]
fn a_refusal_after_a_paired_start_does_not_start_a_plain_sign_in() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/enroll/start",
        Value::Null,
    )
    .expect(|request| assert_eq!(request.body()["pair"], true))
    .refusal(503, "authentication_unavailable")]);
    let mut command = command(
        &replay,
        &server.base,
        vec![status_none(), replay.material(&server.base), cancel()],
        true,
    );
    command.arg("--paste");
    let stdout = with_input(command, "yes\n", 1);
    assert_eq!(stdout.matches(OFFER).count(), 1);
    assert!(!stdout.contains("Continuing without Connected Devices"));
    assert_eq!(server.requests().len(), 1);
    replay.finish_script();
    server.finish();
}

#[test]
fn a_staging_failure_on_the_retry_does_not_start_a_plain_sign_in() {
    let replay = start_again::with_two_keys(MACHINE_KEY_ID);
    let fresh = Fresh::build_mode(
        &replay,
        vec![],
        true,
        start_again::refused_join(&replay, 409, "key_retired"),
        ACCOUNT,
        Asked {
            pair: true,
            paste: true,
        },
    );
    let mut command = command(
        &replay,
        &fresh.server.base,
        vec![
            status_none(),
            replay.material(&fresh.server.base),
            no_copy(),
            replay.proofs(),
            cancel(),
            join_error(
                "material",
                json!({"machine_key_id": start_again::SECOND_KEY_ID}),
                3,
                "device_removed",
                "could not stage keys",
            ),
        ],
        true,
    );
    command.arg("--paste");
    let stdout = with_input(command, &format!("yes\n{}\n", fresh.completion_code), 3);
    assert_eq!(stdout.matches(OFFER).count(), 1);
    assert!(
        !stdout.contains("Continuing without Connected Devices"),
        "{stdout}"
    );
    assert_eq!(
        fresh
            .server
            .requests()
            .iter()
            .filter(|request| request.path == "/v1/machine/enroll/start")
            .count(),
        1
    );
    calls(
        &replay,
        &["status", "material", "copy", "proofs", "cancel", "material"],
    );
    replay.finish_script();
    fresh.server.finish();
}

#[test]
fn only_a_printed_terminal_loopback_link_advises_using_paste_on_another_device() {
    for terminal in [true, false] {
        let replay = PairReplay::new();
        let fresh = plain(&replay, false);
        let mut command = command(&replay, &fresh.server.base, vec![], terminal);
        command.args(["--no-browser", "--no-pair"]);
        let mut stream = Stream::start(&mut command);
        let mut stdout = connect::shown_until(&stream, "Waiting for you to approve");
        fresh.return_code();
        assert_eq!(wait_for_exit(&mut stream.child).code(), Some(0), "{stdout}");
        stdout.extend(stream.lines.iter());
        assert_eq!(stdout.matches(OTHER_DEVICE).count(), usize::from(terminal));
        if terminal {
            let link = stdout.find("Open this page in a browser:").unwrap();
            let advice = stdout.find(OTHER_DEVICE).unwrap();
            assert!(link < advice && advice < stdout.find("Waiting for you to approve").unwrap());
        }
        assert!(!replay.run._dir.path().join("browser.log").exists());
        fresh.server.finish();
    }
}

#[cfg(unix)]
#[test]
fn ctrl_c_at_the_offer_starts_nothing() {
    use std::io::BufRead;
    use std::os::unix::process::ExitStatusExt;

    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    let mut child = command(&replay, &server.base, vec![status_none()], true)
        .args(["--paste"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send, receive) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut shown = Vec::new();
        std::io::BufReader::new(stdout)
            .read_until(b']', &mut shown)
            .unwrap();
        send.send(String::from_utf8(shown).unwrap()).unwrap();
    });
    let shown = receive.recv_timeout(Duration::from_secs(10));
    // SAFETY: this is the child we just spawned and haven't waited for.
    let sent = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) };
    assert_eq!(sent, 0);
    assert_eq!(wait_for_exit(&mut child).signal(), Some(libc::SIGINT));
    reader.join().unwrap();
    assert!(shown.unwrap().ends_with(OFFER));
    assert!(server.requests().is_empty());
    calls(&replay, &["status"]);
    assert!(!replay.run._dir.path().join("browser.log").exists());
    assert_no_pair_files(&replay);
    server.finish();
}
