//! The foreground confirmation belongs after the sign-in but before opening a pair request.
use super::*;

const SUPPORTED: &str = "ck-callosum: --account needs an account id\nRun 'ck callosum use-shared-permissions --help' for usage.";
const OLD_OPTION: &str = "ck-callosum: unexpected argument \"--account\"\nRun 'ck callosum use-shared-permissions --help' for usage.";
const OLD_COMMAND: &str = "unknown command 'use-shared-permissions'";
#[cfg(unix)]
const OLD_CHECK: &str = "ck-callosum: unexpected argument \"--check\"\n";
const REFUSAL: &str = "This computer wasn't connected. Its chats, projects and saved keys stay as they are, and nothing was deleted. Run ck account login --pair to be asked again.";
#[cfg(unix)]
pub(super) const LOCAL_QUESTION: &str = "Join this computer to this account? [y/N]";
#[cfg(unix)]
pub(super) const WILL_ASK: &str = "{\"will_ask\":true}\n";
#[cfg(unix)]
pub(super) const WILL_NOT_ASK: &str = "{\"will_ask\":false}\n";

fn probe(stderr: &str) -> Value {
    json!({"step": "shared-permissions-probe", "usage_error": true, "stderr": stderr, "exit": 1})
}

pub(super) fn supported_probe() -> Value {
    probe(SUPPORTED)
}

pub(super) fn confirm(exit: i32) -> Value {
    json!({"step": "shared-permissions", "account": ACCOUNT, "exit": exit})
}

pub(super) fn probe_count(replay: &PairReplay) -> usize {
    fs::read_to_string(replay.run._dir.path().join("shared-permissions-probes"))
        .unwrap_or_default()
        .lines()
        .count()
}

fn check_count(replay: &PairReplay) -> usize {
    fs::read_to_string(replay.run._dir.path().join("shared-permissions-checks"))
        .unwrap_or_default()
        .lines()
        .count()
}

#[cfg(unix)]
pub(super) fn check(account: &str, stdout: &str, stderr: &str, exit: i32) -> Value {
    json!({"step": "shared-permissions-check", "account": account,
        "recorded": {"stdout": stdout, "stderr": stderr, "exit": exit}})
}

#[cfg(unix)]
fn accept_connection(listener: std::net::TcpListener) -> TcpStream {
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let _ = send.send(listener.accept());
    });
    receive
        .recv_timeout(Duration::from_secs(10))
        .expect("helper did not connect")
        .unwrap()
        .0
}

fn join_script(replay: &PairReplay) -> Vec<Value> {
    vec![
        no_copy(),
        replay.proofs(),
        replay.adopt(),
        replay.status("pending"),
        replay.status("active"),
    ]
}

#[test]
fn old_shared_permissions_probes_do_not_block_the_join() {
    for diagnostic in [
        OLD_OPTION,
        OLD_COMMAND,
        "a different failure",
        &format!("first line\n{SUPPORTED}"),
    ] {
        let replay = PairReplay::new();
        let fresh = Fresh::new(&replay, true, start_again::join_steps(&replay));
        let mut script = vec![probe(diagnostic)];
        script.extend(join_script(&replay));
        fresh.run(
            &replay,
            script,
            Some(ACCOUNT),
            vec![code_event(), approval_wait(), done()],
            0,
        );
        assert_eq!(probe_count(&replay), 1);
        assert_eq!(check_count(&replay), 0);
        start_again::assert_joined(&replay);
    }
}

#[test]
fn declining_shared_permissions_withdraws_staging_and_keeps_stdout_json() {
    let replay = PairReplay::new();
    let fresh = Fresh::new(&replay, true, vec![]);
    let script = vec![
        replay.material(&fresh.server.base),
        supported_probe(),
        confirm(1),
        cancel(),
    ];
    let mut stream =
        Stream::start(&mut replay.command(&fresh.server.base, script, Some(GITHUB_LOGIN)));
    let sample = include_str!("../fixtures/login-pair-json-v1/shared-permissions-declined.jsonl")
        .replace("https://account.example.test", &fresh.server.base);
    let rows: Vec<Value> = sample
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows[2]["message"], REFUSAL);
    stream.expect(rows[0].clone());
    stream.expect(rows[1].clone());
    fresh.return_code();
    stream.expect(rows[2].clone());
    assert_eq!(wait_for_exit(&mut stream.child).code(), Some(1));
    assert_eq!(
        stream.lines.recv_timeout(Duration::from_secs(10)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
    let mut stderr = String::new();
    stream
        .child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert_eq!(
        stderr,
        "Verify it's you\nConnected Devices asks to keep its shared permissions.\n"
    );
    assert_no_pair_files(&replay);
    assert_eq!(probe_count(&replay), 1);
    assert_eq!(check_count(&replay), 0);
    replay.finish_script();
    fresh.server.finish();
}

#[test]
fn apps_sign_in_asks_before_joining_and_a_no_withdraws_staging() {
    for accept in [false, true] {
        let mut replay = PairReplay::new();
        replay.app_input = Some(app_line(ACCOUNT, ACCOUNT));
        replay.view_method = Some("email");
        replay.active = true;
        let mut steps = vec![];
        if accept {
            let answered = replay.run._dir.path().join("shared-permissions-answered");
            let mut first = replay.first_step();
            let check = std::mem::replace(&mut first.check, Box::new(|_| {}));
            first.check = Box::new(move |request| {
                check(request);
                assert!(answered.is_file(), "join started before the answer");
            });
            steps.push(first);
            steps.extend(start_again::join_steps(&replay));
        }
        let server = StandIn::new(steps);
        let mut script = vec![
            replay.material(&server.base),
            supported_probe(),
            confirm(i32::from(!accept)),
        ];
        if accept {
            script.extend([
                no_copy(),
                replay.proofs(),
                replay.adopt(),
                replay.status("active"),
            ]);
        } else {
            script.push(cancel());
        }
        let mut stream = replay.stream(replay.command(&server.base, script, None));
        let expected = if accept {
            vec![done()]
        } else {
            vec![caused(
                refused("shared_permissions_declined", REFUSAL),
                "shared_permissions_declined",
                "sign_in",
                "no",
            )]
        };
        stream.finish(expected, i32::from(!accept));
        if accept {
            start_again::assert_joined(&replay);
        } else {
            assert_no_pair_files(&replay);
        }
        assert_eq!(check_count(&replay), 0);
        replay.finish_script();
        server.finish();
    }
}

#[cfg(unix)]
#[test]
fn a_retry_reuses_delegated_confirmation_only_for_the_same_account() {
    for account in [ACCOUNT, "01MCC5RM000000000000000F77"] {
        retry_sign_in(account);
    }
}

#[cfg(unix)]
fn retry_sign_in(account: &str) {
    let replay = start_again::with_two_keys(MACHINE_KEY_ID);
    let second_key = SigningKey::from_bytes(&[0x42; 32]);
    let fingerprint = machine::fingerprint(&hex(second_key.verifying_key().as_bytes())).unwrap();
    let flow = replay.replay.flow_id();
    let payload = json!({
        "purpose": "machine_complete", "account": account, "flow_id": flow,
        "key_fingerprint": fingerprint, "completion_code_hash": machine::hash(&[30; 32]),
        "signed_in_as": {"method": "github", "email": null, "github_login": GITHUB_LOGIN}
    });
    let challenge = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(payload.to_string()),
        URL_SAFE_NO_PAD.encode([31; 32])
    );
    let mut later = start_again::refused_join(&replay, 409, "key_retired");
    later.extend([
        interactive::paste_start(&replay),
        Step::new(
            "POST",
            "/v1/machine/complete/challenge",
            json!({"challenge": challenge, "expires_at_ms": machine::now_ms() + 120_000}),
        ),
    ]);
    if account == ACCOUNT {
        later.push(
            Step::new("POST", "/v1/machine/complete", Value::Null)
                .refusal(409, "completion_expired"),
        );
    }
    let fresh = Fresh::build_mode(
        &replay,
        vec![],
        true,
        later,
        ACCOUNT,
        Asked {
            pair: true,
            paste: true,
        },
    );
    let mut second_material = replay.material(&fresh.server.base);
    second_material["input"]["machine_key_id"] = json!(start_again::SECOND_KEY_ID);
    let mut script = vec![
        replay.material(&fresh.server.base),
        check(ACCOUNT, WILL_ASK, "", 0),
        confirm(0),
        no_copy(),
        replay.proofs(),
        cancel(),
        second_material,
    ];
    if account != ACCOUNT {
        script.extend([
            check(account, WILL_ASK, "", 0),
            json!({"step": "shared-permissions", "account": account, "exit": 1}),
        ]);
    }
    script.push(cancel());
    let mut terminal = PtyLogin::start(
        replay
            .pair_command(&fresh.server.base, script, None)
            .args(["--paste", "--method", "github"]),
    );
    for _ in 0..2 {
        terminal.until("Paste the completion code");
        terminal.shown.clear();
        terminal.answer(&fresh.completion_code);
    }
    let (message, checks) = if account == ACCOUNT {
        ("The completion code expired. [completion_expired]", 1)
    } else {
        (REFUSAL, 2)
    };
    terminal.until(message);
    assert_eq!(
        wait_for_exit(&mut terminal.child).code(),
        Some(1),
        "{}",
        terminal.shown
    );
    assert_eq!(probe_count(&replay), 0);
    assert_eq!(check_count(&replay), checks);
    replay.finish_script();
    fresh.server.finish();
}

#[cfg(unix)]
pub(super) struct PtyLogin {
    pub(super) child: std::process::Child,
    master: fs::File,
    received: mpsc::Receiver<String>,
    pub(super) shown: String,
}

#[cfg(unix)]
impl PtyLogin {
    pub(super) fn start(command: &mut Command) -> Self {
        use std::os::fd::FromRawFd;

        let (mut master, mut terminal) = (-1, -1);
        // A successful openpty gives the test both sides; the CLI sees the terminal on all three fds.
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut terminal,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(opened, 0);
        let (master, terminal) = unsafe {
            (
                fs::File::from_raw_fd(master),
                fs::File::from_raw_fd(terminal),
            )
        };
        let child = command
            .stdin(terminal.try_clone().unwrap())
            .stdout(terminal.try_clone().unwrap())
            .stderr(terminal)
            .spawn()
            .unwrap();
        let mut reader = master.try_clone().unwrap();
        let (send, received) = mpsc::channel();
        thread::spawn(move || {
            let mut bytes = [0; 256];
            while let Ok(n) = reader.read(&mut bytes) {
                if n == 0
                    || send
                        .send(String::from_utf8_lossy(&bytes[..n]).into_owned())
                        .is_err()
                {
                    break;
                }
            }
        });
        Self {
            child,
            master,
            received,
            shown: String::new(),
        }
    }

    pub(super) fn until(&mut self, text: &str) {
        while !self.shown.contains(text) {
            self.shown.push_str(
                &self
                    .received
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap_or_else(|error| panic!("expected {text:?}: {error}\n{}", self.shown)),
            );
        }
    }

    pub(super) fn answer(&mut self, text: &str) {
        writeln!(self.master, "{text}").unwrap();
    }

    fn interrupt(&self) {
        assert_eq!(
            unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGINT) },
            0
        );
    }
}

#[cfg(unix)]
#[test]
fn only_a_successful_single_true_reply_replaces_the_account_question() {
    for (stdout, stderr, exit) in [
        (WILL_NOT_ASK, "", 0),
        ("", OLD_CHECK, 1),
        ("", OLD_COMMAND, 1),
        ("not a JSON reply\n", "", 0),
        ("{\"will_ask\":true}\nunexpected second line\n", "", 0),
        (WILL_ASK, "unexpected diagnostic\n", 0),
        (WILL_ASK, "unexpected failure\n", 1),
        (WILL_ASK, "", 1),
    ] {
        let replay = PairReplay::new();
        let fresh = Fresh::build_mode(
            &replay,
            vec![],
            false,
            vec![],
            ACCOUNT,
            Asked {
                pair: true,
                paste: true,
            },
        );
        let script = vec![
            replay.material(&fresh.server.base),
            check(ACCOUNT, stdout, stderr, exit),
            cancel(),
        ];
        let mut terminal = PtyLogin::start(
            replay
                .pair_command(&fresh.server.base, script, None)
                .args(["--paste", "--method", "github"]),
        );
        terminal.until("Paste the completion code");
        terminal.answer(&fresh.completion_code);
        terminal.until(LOCAL_QUESTION);
        terminal.answer("no");
        terminal.until(&machine::Error::JoinDeclined.to_string());
        assert_eq!(wait_for_exit(&mut terminal.child).code(), Some(1));
        assert!(
            terminal.shown.find(GITHUB_LOGIN).unwrap()
                < terminal.shown.find(LOCAL_QUESTION).unwrap()
        );
        assert!(!terminal.shown.contains("Verify it's you"));
        assert!(!terminal.shown.contains(OLD_CHECK.trim_end()));
        assert_eq!(check_count(&replay), 1);
        assert_eq!(probe_count(&replay), 0);
        assert_no_pair_files(&replay);
        replay.finish_script();
        fresh.server.finish();
    }
}

#[cfg(unix)]
#[test]
fn a_plain_login_asks_locally_without_checking_shared_permissions() {
    let replay = PairReplay::new();
    let fresh = Fresh::build_mode(
        &replay,
        vec![],
        false,
        vec![],
        ACCOUNT,
        Asked {
            pair: false,
            paste: true,
        },
    );
    let mut terminal = PtyLogin::start(
        replay
            .cli(&fresh.server.base)
            .args(["login", "--no-pair", "--paste", "--method", "github"])
            .env(
                "CK_ACCOUNT_TEST_SYSTEM_NAME",
                s(replay.replay.computer(), "name"),
            ),
    );
    terminal.until("Paste the completion code");
    terminal.answer(&fresh.completion_code);
    terminal.until(LOCAL_QUESTION);
    terminal.answer("no");
    terminal.until(&machine::Error::JoinDeclined.to_string());
    assert_eq!(wait_for_exit(&mut terminal.child).code(), Some(1));
    assert_eq!(check_count(&replay), 0);
    assert_eq!(probe_count(&replay), 0);
    assert_no_pair_files(&replay);
    fresh.server.finish();
}

#[cfg(unix)]
#[test]
fn a_foreground_success_is_accepted_if_the_question_is_no_longer_needed() {
    let replay = PairReplay::new();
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
    let mut silent = confirm(0);
    silent["silent"] = json!(true);
    let mut script = vec![
        replay.material(&fresh.server.base),
        check(ACCOUNT, WILL_ASK, "", 0),
        silent,
    ];
    script.extend(join_script(&replay));
    let mut terminal = PtyLogin::start(
        replay
            .pair_command(&fresh.server.base, script, None)
            .args(["--paste", "--method", "github"]),
    );
    terminal.until("Paste the completion code");
    terminal.answer(&fresh.completion_code);
    assert_eq!(
        wait_for_exit(&mut terminal.child).code(),
        Some(0),
        "{}",
        terminal.shown
    );
    assert_eq!(check_count(&replay), 1);
    assert_eq!(probe_count(&replay), 0);
    start_again::assert_joined(&replay);
    replay.finish_script();
    fresh.server.finish();
}

#[cfg(unix)]
#[test]
fn interrupting_the_read_only_check_withdraws_staging_without_asking() {
    let replay = PairReplay::new();
    let fresh = Fresh::build_mode(
        &replay,
        vec![],
        false,
        vec![],
        ACCOUNT,
        Asked {
            pair: true,
            paste: true,
        },
    );
    let gate = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut paused = check(ACCOUNT, WILL_ASK, "", 0);
    paused["release_socket"] = json!(gate.local_addr().unwrap().to_string());
    let script = vec![replay.material(&fresh.server.base), paused, cancel()];
    let mut terminal = PtyLogin::start(
        replay
            .pair_command(&fresh.server.base, script, None)
            .args(["--paste", "--method", "github"]),
    );
    terminal.until("Paste the completion code");
    terminal.answer(&fresh.completion_code);
    let mut socket = accept_connection(gate);
    terminal.interrupt();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    assert_eq!(socket.read(&mut [0]).unwrap(), 0);
    terminal.until(REFUSAL);
    assert_eq!(wait_for_exit(&mut terminal.child).code(), Some(1));
    assert!(!terminal.shown.contains(LOCAL_QUESTION));
    assert_eq!(check_count(&replay), 1);
    assert_eq!(probe_count(&replay), 0);
    assert_no_pair_files(&replay);
    replay.finish_script();
    fresh.server.finish();
}

#[cfg(unix)]
#[test]
fn the_question_uses_the_terminal_before_the_join_and_ctrl_c_declines() {
    const PREVIOUS_ACCOUNT: &str = "01MCC5RM000000000000000F77";
    for (delegated, answer, helper_exit) in [
        (false, Some("yes"), 0),
        (false, None, 0),
        (true, Some("yes"), 0),
        (true, Some("no"), 1),
        (true, None, 0),
        (true, Some("yes"), 2),
    ] {
        let stop = answer.is_none();
        let joined = !stop && helper_exit == 0;
        let replay = account_key::removed_from(PREVIOUS_ACCOUNT);
        let lifetime = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let cancel_gate = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let later = if !joined {
            vec![]
        } else {
            let mut steps = start_again::join_steps(&replay);
            let answered = replay.run._dir.path().join("shared-permissions-answered");
            let check = std::mem::replace(&mut steps[0].check, Box::new(|_| {}));
            steps[0].check = Box::new(move |request| {
                check(request);
                assert!(
                    answered.is_file(),
                    "pair challenge opened before the question was answered"
                );
            });
            steps
        };
        let fresh = Fresh::build_mode(
            &replay,
            vec![account_key::key_is_revoked()],
            !delegated || joined,
            later,
            ACCOUNT,
            Asked {
                pair: true,
                paste: true,
            },
        );
        let mut question = confirm(helper_exit);
        question["terminal"] = json!(true);
        question["answer"] = json!(answer);
        let shows_password_prompt = stop || helper_exit == 1;
        question["password_prompt"] = json!(shows_password_prompt);
        if stop {
            question["lifetime_socket"] = json!(lifetime.local_addr().unwrap().to_string());
        }
        let probe = if delegated {
            check(ACCOUNT, WILL_ASK, "", 0)
        } else {
            supported_probe()
        };
        let mut script = vec![replay.material(&fresh.server.base), probe, question];
        if stop {
            let mut cancel = cancel();
            cancel["release_socket"] = json!(cancel_gate.local_addr().unwrap().to_string());
            script.push(cancel);
        } else if joined {
            script.extend(join_script(&replay));
        } else {
            script.push(cancel());
        }

        let mut terminal = PtyLogin::start(
            replay
                .pair_command(
                    &fresh.server.base,
                    script,
                    (!delegated).then_some(GITHUB_LOGIN),
                )
                .args(["--paste", "--method", "github"]),
        );
        terminal.until("Paste the completion code");
        terminal.answer(&fresh.completion_code);
        terminal.until("Verify it's you");
        assert_eq!(
            fresh
                .server
                .requests()
                .iter()
                .any(|r| r.path == "/v1/machine/complete"),
            !delegated,
            "only a delegated question must be answered before signed completion",
        );
        if shows_password_prompt {
            terminal.until("Password: ");
        }
        if stop {
            let mut helper = accept_connection(lifetime);
            helper
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut pid = [0; 4];
            helper.read_exact(&mut pid).unwrap();
            let helper_pid = u32::from_be_bytes(pid);
            if delegated {
                // Connected Devices can receive Ctrl-C first; ck account still has to discard
                // the staged pairing keys.
                assert_eq!(
                    unsafe { libc::kill(helper_pid as libc::pid_t, libc::SIGINT) },
                    0
                );
            } else {
                // Signal only ck account so it has to stop the Connected Devices helper itself.
                terminal.interrupt();
            }
            let mut byte = [0];
            let closed = helper.read(&mut byte);
            if !matches!(closed, Ok(0)) {
                // Release a helper left behind by a broken implementation before failing.
                let _ = writeln!(terminal.master, "yes");
            }
            assert!(
                matches!(closed, Ok(0)),
                "question process still holds its socket: {closed:?}"
            );
            let mut gate = accept_connection(cancel_gate);
            #[cfg(target_os = "linux")]
            assert!(
                !std::path::Path::new(&format!("/proc/{helper_pid}")).exists(),
                "the question process was not reaped before cancellation"
            );
            gate.write_all(&[1]).unwrap();
            terminal.until(REFUSAL);
            assert!(
                terminal
                    .shown
                    .contains(&format!("Password: \r\nck account: {REFUSAL}")),
                "{}",
                terminal.shown
            );
        } else if let Some(answer) = answer {
            terminal.answer(answer);
            if helper_exit == 1 {
                terminal.until(REFUSAL);
                assert!(
                    terminal
                        .shown
                        .contains(&format!("Password: no\r\nck account: {REFUSAL}")),
                    "{}",
                    terminal.shown
                );
            } else if helper_exit == 2 {
                terminal.until("ck callosum ended unexpectedly");
            }
        }
        let shown = &terminal.shown;
        assert_eq!(
            wait_for_exit(&mut terminal.child).code(),
            Some(if helper_exit == 2 {
                4
            } else {
                i32::from(!joined)
            }),
            "{shown}"
        );
        let signed_in = shown
            .find(&format!("This sign-in used GitHub as @{GITHUB_LOGIN}."))
            .unwrap();
        let previous = shown
            .find(&format!(
                "This computer was previously in account {PREVIOUS_ACCOUNT}."
            ))
            .unwrap();
        let question = shown.find("Verify it's you").unwrap();
        assert!(signed_in < previous && previous < question, "{shown}");
        assert!(!shown.contains(LOCAL_QUESTION), "{shown}");
        if joined {
            start_again::assert_joined(&replay);
        } else {
            assert!(!replay.run.paths.enrollment.exists());
            assert!(!replay.run.registration.exists());
        }
        assert_eq!(probe_count(&replay), usize::from(!delegated));
        assert_eq!(check_count(&replay), usize::from(delegated));
        replay.finish_script();
        fresh.server.finish();
    }
}

#[cfg(unix)]
#[test]
fn an_offered_connection_asks_for_the_account_only_once_too() {
    let replay = PairReplay::new();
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
    let mut script = vec![
        step("status", Value::Null, json!({"state": "none"})),
        replay.material(&fresh.server.base),
        check(ACCOUNT, WILL_ASK, "", 0),
        confirm(0),
    ];
    script.extend(join_script(&replay));
    fs::write(replay.script_path(), json!(script).to_string()).unwrap();
    let mut terminal = PtyLogin::start(
        replay
            .cli(&fresh.server.base)
            .args(["login", "--paste", "--method", "github"])
            .env(
                "CK_ACCOUNT_TEST_SYSTEM_NAME",
                s(replay.replay.computer(), "name"),
            ),
    );
    terminal.until("Also connect this computer to your other devices? [Y/n]");
    terminal.answer("yes");
    terminal.until("Paste the completion code");
    terminal.answer(&fresh.completion_code);
    assert_eq!(
        wait_for_exit(&mut terminal.child).code(),
        Some(0),
        "{}",
        terminal.shown
    );
    assert_eq!(check_count(&replay), 1);
    assert_eq!(probe_count(&replay), 0);
    start_again::assert_joined(&replay);
    replay.finish_script();
    fresh.server.finish();
}
