use super::*;
use std::{
    io::{self, Write},
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

fn approval_steps() -> (String, Vec<Step>) {
    let target = public_key([9; 32]);
    let view = machine_enrollment(ENROLLMENT_ID, &target, "pending");
    let mut steps = token_steps();
    steps.extend([
        Step::new(
            "GET",
            "/v1/machine/approvals",
            json!({"enrollments": [view.clone()], "cursor": null}),
        ),
        Step::new(
            "POST",
            format!("/v1/machine/approvals/{ENROLLMENT_ID}/challenge"),
            action_challenge(&view, "approve"),
        ),
    ]);
    (code(&target), steps)
}

fn approve(home: &StateHome, server: &StandIn, code: &str) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            &server.base,
            "devices",
            "approve",
            ENROLLMENT_ID,
        ])
        .env(platform::STATE_ENV, home._dir.path())
        .env("CK_AUTH_BIN", home._dir.path().join("ck-auth"))
        .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{code}").unwrap();
    child
}

fn wait_for<T>(mut read: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(value) = read() {
            return Some(value);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn end_and_read(mut child: Child) -> Output {
    if wait_for(|| child.try_wait().unwrap()).is_none() {
        let _ = kill(-(child.id() as i32), libc::SIGKILL);
        let output = child.wait_with_output().unwrap();
        panic!("approval didn't exit after Ctrl-C: {output:?}");
    }
    child.wait_with_output().unwrap()
}

fn kill(pid: i32, signal: i32) -> io::Result<()> {
    // Targets are children of this test or their dedicated process group.
    (unsafe { libc::kill(pid, signal) } == 0)
        .then_some(())
        .ok_or_else(io::Error::last_os_error)
}

#[test]
fn interrupting_vault_verification_says_nothing_was_approved_and_reaps_the_vault() {
    for recipient in ["account", "terminal process group", "vault"] {
        let home = StateHome::with_machine();
        let marker = home._dir.path().join("approval-vault-pid");
        fs::write(&marker, "").unwrap();
        let (code, steps) = approval_steps();
        let server = StandIn::new(steps);
        let child = approve(&home, &server, &code);
        let Some(vault_pid) = wait_for(|| fs::read_to_string(&marker).ok()?.parse::<i32>().ok())
        else {
            let _ = kill(-(child.id() as i32), libc::SIGKILL);
            let output = child.wait_with_output().unwrap();
            panic!("the vault didn't reach verification: {output:?}");
        };
        let account_pid = child.id() as i32;
        let sent_to = match recipient {
            "account" => account_pid,
            "terminal process group" => -account_pid,
            _ => vault_pid,
        };
        kill(sent_to, libc::SIGINT).unwrap();
        let output = end_and_read(child);
        let vault_gone = kill(vault_pid, 0).is_err_and(|e| e.raw_os_error() == Some(libc::ESRCH));
        if !vault_gone {
            let _ = kill(vault_pid, libc::SIGKILL);
        }
        assert!(
            vault_gone,
            "the vault survived an interrupt sent to {recipient}"
        );
        assert_eq!(output.status.signal(), Some(libc::SIGINT), "{output:?}");
        assert_eq!(output.stderr, b"Nothing was approved.\n", "{recipient}");
        assert_eq!(server.requests().len(), 4, "no approval POST was sent");
        server.finish();
    }
}

#[test]
fn interrupting_after_the_signature_was_sent_leaves_the_result_unconfirmed() {
    let home = StateHome::with_machine();
    let (code, mut steps) = approval_steps();
    let (sent, received) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    steps.push(
        Step::new(
            "POST",
            format!("/v1/machine/approvals/{ENROLLMENT_ID}/approve"),
            Value::Null,
        )
        .expect(move |request| {
            exactly(request.body(), &["challenge_id", "signature"]);
            assert_eq!(request.body()["challenge_id"], CHALLENGE_ID);
            assert_eq!(request.body()["signature"].as_str().unwrap().len(), 128);
            sent.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(12)).unwrap();
        })
        .disconnect(),
    );
    let server = StandIn::new(steps);
    let child = approve(&home, &server, &code);
    if received.recv_timeout(Duration::from_secs(8)).is_err() {
        let _ = kill(-(child.id() as i32), libc::SIGKILL);
        let output = child.wait_with_output().unwrap();
        panic!("the approval POST didn't arrive: {output:?}");
    }
    kill(child.id() as i32, libc::SIGINT).unwrap();
    let output = end_and_read(child);
    release.send(()).unwrap();
    assert_eq!(output.status.signal(), Some(libc::SIGINT), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("the requested outcome is unconfirmed; local enrollment state was kept."),
        "{stderr}"
    );
    assert!(!stderr.contains("Nothing was approved."), "{stderr}");
    server.finish();
}
