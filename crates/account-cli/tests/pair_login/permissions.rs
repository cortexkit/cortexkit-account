//! The foreground confirmation belongs after the sign-in but before opening a pair request.
use super::*;

const SUPPORTED: &str = "ck-callosum: --account needs an account id\nRun 'ck callosum use-shared-permissions --help' for usage.";
const OLD_OPTION: &str = "ck-callosum: unexpected argument \"--account\"\nRun 'ck callosum use-shared-permissions --help' for usage.";
const OLD_COMMAND: &str = "unknown command 'use-shared-permissions'";
const REFUSAL: &str = "This computer wasn't connected. Its chats, projects and saved keys stay as they are, and nothing was deleted. Run ck account login --pair to be asked again.";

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
        replay.finish_script();
        server.finish();
    }
}

#[cfg(unix)]
#[test]
fn a_new_sign_in_for_another_account_asks_again() {
    use std::os::fd::FromRawFd;
    const OTHER_ACCOUNT: &str = "01MCC5RM000000000000000F77";
    let replay = start_again::with_two_keys(MACHINE_KEY_ID);
    let second_key = SigningKey::from_bytes(&[0x42; 32]);
    let fingerprint = machine::fingerprint(&hex(second_key.verifying_key().as_bytes())).unwrap();
    let flow = replay.replay.flow_id();
    let code = URL_SAFE_NO_PAD.encode([30; 32]);
    let payload = json!({
        "purpose": "machine_complete", "account": OTHER_ACCOUNT, "flow_id": flow,
        "key_fingerprint": fingerprint, "completion_code_hash": machine::hash(&[30; 32]),
        "signed_in_as": {"method": "github", "email": null, "github_login": GITHUB_LOGIN}
    });
    let challenge = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(payload.to_string()),
        URL_SAFE_NO_PAD.encode([31; 32])
    );
    let completed = replay.replay.completed();
    let parts: Vec<_> = completed.attestation.split('.').collect();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    // The test service's second completion names the account the person just confirmed.
    claims["account"] = json!(OTHER_ACCOUNT);
    let attestation = format!(
        "{}.{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(claims.to_string()),
        parts[2]
    );
    let mut later = start_again::refused_join(&replay, 409, "key_retired");
    later.extend([
        interactive::paste_start(&replay),
        Step::new("POST", "/v1/machine/complete/challenge", json!({"challenge": challenge, "expires_at_ms": machine::now_ms() + 120_000})),
        Step::new("POST", "/v1/machine/complete", json!({"enrollment_authorization": completed.authorization.as_str(), "attestation": attestation})),
    ]);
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
    let script = vec![
        replay.material(&fresh.server.base),
        supported_probe(),
        confirm(0),
        no_copy(),
        replay.proofs(),
        cancel(),
        second_material,
        supported_probe(),
        json!({"step": "shared-permissions", "account": OTHER_ACCOUNT, "exit": 1}),
        cancel(),
    ];
    fs::write(replay.script_path(), json!(script).to_string()).unwrap();
    let (mut master, mut terminal) = (-1, -1);
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut terminal,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    let (mut master, terminal) = unsafe {
        (
            fs::File::from_raw_fd(master),
            fs::File::from_raw_fd(terminal),
        )
    };
    let mut reader = master.try_clone().unwrap();
    let shown = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = reader.read_to_end(&mut bytes);
        bytes
    });
    let mut child = replay
        .cli(&fresh.server.base)
        .args(["login", "--pair", "--paste", "--method", "github"])
        .env(
            "CK_ACCOUNT_TEST_SYSTEM_NAME",
            s(replay.replay.computer(), "name"),
        )
        .env("CK_BIN", &replay.ck)
        .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
        .stdin(terminal.try_clone().unwrap())
        .stdout(terminal.try_clone().unwrap())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(terminal);
    write!(master, "{code}\ny\n{code}\ny\n").unwrap();
    let status = wait_for_exit(&mut child);
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    drop(master);
    let shown = shown.join().unwrap();
    assert_eq!(
        status.code(),
        Some(1),
        "{}\n{stderr}",
        String::from_utf8_lossy(&shown)
    );
    assert!(
        stderr.contains(REFUSAL),
        "{}\n{stderr}",
        String::from_utf8_lossy(&shown)
    );
    assert_eq!(probe_count(&replay), 2);
    replay.finish_script();
    fresh.server.finish();
}

#[cfg(unix)]
#[test]
fn the_question_uses_the_terminal_before_the_join_and_ctrl_c_declines() {
    use std::os::fd::FromRawFd;

    for stop in [false, true] {
        let replay = PairReplay::new();
        let lifetime = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let cancel_gate = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let later = if stop {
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
            vec![],
            true,
            later,
            ACCOUNT,
            Asked {
                pair: true,
                paste: true,
            },
        );
        let mut question = confirm(0);
        question["terminal"] = json!(true);
        if stop {
            question["lifetime_socket"] = json!(lifetime.local_addr().unwrap().to_string());
        }
        let mut script = vec![
            replay.material(&fresh.server.base),
            supported_probe(),
            question,
        ];
        if stop {
            let mut cancel = cancel();
            cancel["release_socket"] = json!(cancel_gate.local_addr().unwrap().to_string());
            script.push(cancel);
        } else {
            script.extend(join_script(&replay));
        }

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
        let (mut master, terminal) = unsafe {
            (
                fs::File::from_raw_fd(master),
                fs::File::from_raw_fd(terminal),
            )
        };
        let mut child = replay
            .pair_command(&fresh.server.base, script, Some(GITHUB_LOGIN))
            .args(["--paste", "--method", "github"])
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
        let mut shown = String::new();
        let mut until = |text| {
            while !shown.contains(text) {
                shown.push_str(
                    &received
                        .recv_timeout(Duration::from_secs(10))
                        .unwrap_or_else(|error| panic!("expected {text:?}: {error}\n{shown}")),
                );
            }
        };
        until("Paste the completion code");
        writeln!(master, "{}", fresh.completion_code).unwrap();
        until("Verify it's you");
        if stop {
            let mut helper = accept_connection(lifetime);
            helper
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut pid = [0; 4];
            helper.read_exact(&mut pid).unwrap();
            let helper_pid = u32::from_be_bytes(pid);
            // Signal only ck account so it has to stop the Connected Devices helper and withdraw staging.
            assert_eq!(
                unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) },
                0
            );
            let mut byte = [0];
            let closed = helper.read(&mut byte);
            if !matches!(closed, Ok(0)) {
                // Release a helper left behind by a broken implementation before failing.
                let _ = writeln!(master, "yes");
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
            #[cfg(not(target_os = "linux"))]
            let _ = helper_pid;
            gate.write_all(&[1]).unwrap();
            until(REFUSAL);
        } else {
            writeln!(master, "yes").unwrap();
        }
        assert_eq!(
            wait_for_exit(&mut child).code(),
            Some(i32::from(stop)),
            "{shown}"
        );
        if stop {
            assert_no_pair_files(&replay);
        } else {
            start_again::assert_joined(&replay);
        }
        assert_eq!(probe_count(&replay), 1);
        replay.finish_script();
        fresh.server.finish();
    }
}
