use super::*;

const NOW: u64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;
const OTHER_ACCOUNT: &str = "01MAMKB8F6N8PXEQ1VVQQ8JTQS";
const START: &str = "/v1/machine/enroll/start";
const QUESTION: &str = "An earlier request to join this computer was cancelled or declined. That account accepts a new one in about 23 hours. You can sign in to another one now. Go on? [y/N]";

pub(super) fn note_path(replay: &PairReplay) -> PathBuf {
    replay
        .run
        .paths
        .machine
        .with_file_name("enrollment-cooldown.json")
}

fn note(replay: &PairReplay, account: &str, until_ms: u64) {
    cortexkit_account_cli::secret_file::write_secret_atomic(
        &note_path(replay),
        json!({"account": account, "until_ms": until_ms})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
}

fn login(replay: &PairReplay, server: &StandIn, pair: bool, terminal: bool) -> Command {
    let mut command = replay.cli(&server.base);
    command
        .args(["login", "--method", "github"])
        .env("CK_ACCOUNT_TEST_NOW_MS", NOW.to_string())
        .env(
            "CK_ACCOUNT_TEST_SYSTEM_NAME",
            s(replay.replay.computer(), "name"),
        )
        .env("DISPLAY", ":0");
    if terminal {
        command.env("CK_ACCOUNT_TEST_ASSUME_TTY", "1");
    } else {
        command.env_remove("CK_ACCOUNT_TEST_ASSUME_TTY");
    }
    if pair {
        command.arg("--pair");
    }
    command
}

fn answer(command: &mut Command, input: &str) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Drop the input writer, even for an empty answer. Some runs must not read it at all.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    finished(child)
}

fn start_step() -> Step {
    Step::new("POST", START, Value::Null)
}

#[test]
fn either_login_asks_before_requesting_a_link_and_only_yes_continues() {
    for pair in [false, true] {
        let replay = PairReplay::new();
        note(&replay, ACCOUNT, NOW + 23 * HOUR);
        let server = StandIn::new(vec![]);
        for input in ["no\n", "\n", ""] {
            let output = answer(
                login(&replay, &server, pair, true).args([
                    "--no-browser",
                    "--account",
                    GITHUB_LOGIN,
                ]),
                input,
            );
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), QUESTION);
            assert!(!replay.run.paths.machine.exists());
        }
        assert!(server.requests().is_empty());
        server.finish();

        let flow_id = replay.replay.flow_id();
        let token = URL_SAFE_NO_PAD.encode([29; 32]);
        let server = StandIn::new(vec![start_step().reply_with(move |req| {
            let base = format!("http://{}", req.header("host").unwrap());
            json!({
                "flow_id": flow_id, "open_token": token,
                "approval_url": approval_url(&base, &flow_id, &token),
                "comparison_phrase": PHRASE, "expires_at_ms": NOW + 120_000,
                "paste_user_code": "ABCD-EFGH"
            })
        })]);
        if pair {
            fs::write(
                replay.script_path(),
                json!([replay.material(&server.base), cancel()]).to_string(),
            )
            .unwrap();
        }
        let output = answer(
            login(&replay, &server, pair, true).args(["--paste", "--account", ACCOUNT]),
            "Yes\n\n",
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.find(QUESTION).unwrap() < stdout.find("Paste the completion code").unwrap(),
            "{output:?}"
        );
        assert_eq!(server.requests()[0].path, START);
        if pair {
            replay.finish_script();
        }
        server.finish();
    }
}

#[test]
fn scripts_and_json_do_not_ask_and_a_timed_refusal_replaces_the_note() {
    let replay = PairReplay::new();
    note(&replay, ACCOUNT, NOW + 23 * HOUR);
    let server = StandIn::new(vec![start_step().refusal(503, "authentication_unavailable")]);
    let output = answer(
        login(&replay, &server, false, false).args(["--account", ACCOUNT]),
        "",
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    server.finish();

    let server = StandIn::new(vec![start_step().status(429).raw_reply(
        json!({"error": "enrollment_cooldown", "retry_after_s": 5 * 3600}).to_string(),
    )]);
    fs::write(
        replay.script_path(),
        json!([replay.material(&server.base), cancel()]).to_string(),
    )
    .unwrap();
    let output = answer(
        login(&replay, &server, true, true).args(["--json", "--account", ACCOUNT]),
        "",
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let event: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(event["event"], "refused");
    assert_eq!(event["retry_after_s"], 5 * 3600);
    let saved: Value = serde_json::from_slice(&fs::read(note_path(&replay)).unwrap()).unwrap();
    assert_eq!(
        saved,
        json!({"account": ACCOUNT, "until_ms": NOW + 5 * HOUR})
    );
    replay.finish_script();
    server.finish();
}

#[test]
fn a_refusal_without_a_delay_does_not_make_a_note() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![start_step().refusal(429, "enrollment_cooldown")]);
    let output = answer(
        login(&replay, &server, false, false).args(["--account", ACCOUNT]),
        "",
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(!note_path(&replay).exists());
    server.finish();
}

#[test]
fn an_expired_damaged_or_implausible_note_is_forgotten() {
    for data in [
        json!({"account": ACCOUNT, "until_ms": NOW}).to_string(),
        "not JSON".into(),
        json!({"account": ACCOUNT, "until_ms": NOW + 48 * HOUR + 1}).to_string(),
    ] {
        let replay = PairReplay::new();
        let path = note_path(&replay);
        cortexkit_account_cli::secret_file::write_secret_atomic(&path, data.as_bytes()).unwrap();
        let server = StandIn::new(vec![start_step().refusal(503, "authentication_unavailable")]);
        let output = answer(login(&replay, &server, false, true).arg("--no-browser"), "");
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("You can sign in to another one now"),
            "{output:?}"
        );
        assert!(!path.exists());
        server.finish();
    }
}

#[test]
fn another_account_can_sign_in_and_only_the_matching_success_clears_the_note() {
    let replay = PairReplay::new();
    note(&replay, OTHER_ACCOUNT, NOW + 23 * HOUR);
    let server = StandIn::new(vec![start_step().refusal(503, "authentication_unavailable")]);
    let output = answer(
        login(&replay, &server, false, true).args(["--account", ACCOUNT, "--no-browser"]),
        "",
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("You can sign in to another one now"),
        "{output:?}"
    );
    assert!(note_path(&replay).exists());
    server.finish();

    for (noted, retained) in [(OTHER_ACCOUNT, true), (ACCOUNT, false)] {
        let replay = PairReplay::new();
        note(&replay, noted, machine::now_ms() + 23 * HOUR);
        Fresh::new(&replay, true, start_again::join_steps(&replay)).run(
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
        assert_eq!(note_path(&replay).exists(), retained);
    }
}

#[test]
fn resuming_a_waiting_pair_does_not_ask_even_with_a_live_note() {
    let replay = PairReplay::new();
    let mut steps = vec![replay.pending_poll()];
    steps.extend(replay.collect_steps());
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    note(&replay, ACCOUNT, machine::now_ms() + 23 * HOUR);
    let script = vec![
        replay.adopt(),
        replay.status("pending"),
        replay.status("active"),
    ];
    let output = answer(
        replay
            .pair_command(&server.base, script, None)
            .arg("--resume")
            .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1"),
        "",
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("You can sign in to another one now"),
        "{stdout}"
    );
    assert!(!note_path(&replay).exists());
    replay.finish_script();
    server.finish();
}
