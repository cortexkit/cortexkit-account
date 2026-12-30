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

#[cfg(unix)]
#[test]
fn the_question_uses_the_terminal_before_the_join_and_ctrl_c_declines() {
    use std::os::fd::FromRawFd;

    for stop in [false, true] {
        let replay = PairReplay::new();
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
        let mut script = vec![
            replay.material(&fresh.server.base),
            supported_probe(),
            question,
        ];
        if stop {
            script.push(cancel());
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
            // Signal only ck account so it has to stop the Connected Devices helper and withdraw staging.
            assert_eq!(
                unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) },
                0
            );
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
