use std::{
    io::{self, Read, Write},
    process::{Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

use zeroize::Zeroizing;

const STDOUT_LIMIT: u64 = 1024 * 1024;
const STDERR_LIMIT: u64 = 64 * 1024;
const EXIT_CHECK_INTERVAL: Duration = Duration::from_millis(10);
pub(crate) const VAULT_LOCKED_DIAGNOSTIC: &str =
    "error: Locked. Enter the vault's password with `ck auth unlock`.";
pub(crate) const VAULT_LOCKED_MESSAGE: &str =
    "The Credential Vault is locked. Enter its password with `ck auth unlock`.";

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("the helper could not be started")]
    Spawn,
    #[error("the helper closed its input early")]
    Input,
    #[error("the helper's output could not be read")]
    Output,
    #[error("the helper exceeded its {0} limit")]
    OutputLimit(&'static str),
    #[error("the helper did not finish in time")]
    Timeout,
    #[error("the helper was interrupted")]
    Interrupted,
}

enum Done {
    Input,
    Stdout(Zeroizing<Vec<u8>>),
    Stderr {
        matched: bool,
        only_line: bool,
        empty: bool,
    },
}

/// Without `input` the helper reads nothing. It never gets this program's own input: its output
/// isn't shown, so it would wait for an answer to a question that nobody sees.
pub(crate) fn run_bounded(
    command: Command,
    input: Option<&[u8]>,
    timeout: Duration,
    deadline: Option<Instant>,
) -> Result<(ExitStatus, Zeroizing<Vec<u8>>), RunError> {
    let reply = run_checking_diagnostic(command, input, timeout, deadline, &[])?;
    Ok((reply.status, reply.stdout))
}

pub(crate) struct CheckedReply {
    pub status: ExitStatus,
    pub stdout: Zeroizing<Vec<u8>>,
    pub matched: bool,
    pub(crate) only_line: bool,
    pub(crate) stderr_empty: bool,
}

impl CheckedReply {
    pub(crate) fn vault_password_locked(&self) -> bool {
        // The exit code alone is also used for other vault and key errors.
        self.status.code() == Some(4) && self.stdout.is_empty() && self.only_line
    }
}

pub(crate) fn run_vault_command(
    command: Command,
    input: Option<&[u8]>,
    timeout: Duration,
    deadline: Option<Instant>,
) -> Result<CheckedReply, RunError> {
    run_vault_command_interruptibly(command, input, timeout, deadline, None)
}

pub(crate) fn run_vault_command_interruptibly(
    command: Command,
    input: Option<&[u8]>,
    timeout: Duration,
    deadline: Option<Instant>,
    interrupted: Option<&AtomicBool>,
) -> Result<CheckedReply, RunError> {
    run_command(
        command,
        input,
        timeout,
        deadline,
        &[VAULT_LOCKED_DIAGNOSTIC],
        interrupted,
    )
}

/// Compare an older helper's first error line without passing its diagnostics to the caller.
/// The byte limit and the deadline apply even when the first line matches.
pub(crate) fn run_checking_diagnostic(
    command: Command,
    input: Option<&[u8]>,
    timeout: Duration,
    deadline: Option<Instant>,
    first_lines: &'static [&'static str],
) -> Result<CheckedReply, RunError> {
    run_command(command, input, timeout, deadline, first_lines, None)
}

pub(crate) fn run_command(
    mut command: Command,
    input: Option<&[u8]>,
    timeout: Duration,
    deadline: Option<Instant>,
    first_lines: &'static [&'static str],
    interrupted: Option<&AtomicBool>,
) -> Result<CheckedReply, RunError> {
    let now = Instant::now();
    let own_deadline = now + timeout;
    let deadline = deadline.map_or(own_deadline, |deadline| deadline.min(own_deadline));
    remaining_time(deadline, interrupted)?;
    let mut child = command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| RunError::Spawn)?;

    // Drain both streams while writing: a helper can fill its output pipes before it reads stdin.
    let (send, receive) = mpsc::channel();
    if let Some((mut stdin, input)) = child.stdin.take().zip(input) {
        let payload = Zeroizing::new(input.to_vec());
        let send = send.clone();
        thread::spawn(move || {
            let result = stdin
                .write_all(&payload)
                .map(|_| Done::Input)
                .map_err(|_| RunError::Input);
            drop(stdin);
            let _ = send.send(result);
        });
    }
    let stdout = child.stdout.take().expect("piped stdout");
    let send_stdout = send.clone();
    thread::spawn(move || {
        let mut bytes = Zeroizing::new(Vec::new());
        let result = match stdout.take(STDOUT_LIMIT + 1).read_to_end(&mut bytes) {
            Ok(n) if n as u64 <= STDOUT_LIMIT => Ok(Done::Stdout(bytes)),
            Ok(_) => Err(RunError::OutputLimit("stdout")),
            Err(_) => Err(RunError::Output),
        };
        let _ = send_stdout.send(result);
    });
    let stderr = child.stderr.take().expect("piped stderr");
    thread::spawn(move || {
        let mut reader = stderr.take(STDERR_LIMIT + 1);
        let mut bytes = Zeroizing::new(Vec::new());
        let drained = if !first_lines.is_empty() {
            reader.read_to_end(&mut bytes).map(|n| n as u64)
        } else {
            io::copy(&mut reader, &mut io::sink())
        };
        let result = match drained {
            Ok(n) if n <= STDERR_LIMIT => {
                let mut lines = std::str::from_utf8(&bytes).unwrap_or_default().lines();
                let matched = lines.next().is_some_and(|line| first_lines.contains(&line));
                Ok(Done::Stderr {
                    matched,
                    only_line: matched && lines.next().is_none(),
                    empty: n == 0,
                })
            }
            Ok(_) => Err(RunError::OutputLimit("stderr")),
            Err(_) => Err(RunError::Output),
        };
        let _ = send.send(result);
    });

    let result = (|| {
        let mut pending = 2 + usize::from(input.is_some());
        let mut stdout = Zeroizing::new(Vec::new());
        let mut matched = false;
        let mut only_line = false;
        let mut stderr_empty = false;
        while pending > 0 {
            let remaining = remaining_time(deadline, interrupted)?;
            // Check for Ctrl-C even when the child still has both output pipes open.
            let interval = if interrupted.is_some() {
                remaining.min(EXIT_CHECK_INTERVAL)
            } else {
                remaining
            };
            match receive.recv_timeout(interval) {
                Ok(event) => {
                    match event? {
                        Done::Input => {}
                        Done::Stdout(bytes) => stdout = bytes,
                        Done::Stderr {
                            matched: found,
                            only_line: single,
                            empty,
                        } => {
                            matched = found;
                            only_line = single;
                            stderr_empty = empty;
                        }
                    }
                    pending -= 1;
                }
                Err(RecvTimeoutError::Timeout) if interrupted.is_some() => continue,
                Err(RecvTimeoutError::Timeout) => return Err(RunError::Timeout),
                Err(RecvTimeoutError::Disconnected) => return Err(RunError::Output),
            }
        }
        loop {
            let remaining = remaining_time(deadline, interrupted)?;
            if let Some(status) = child.try_wait().map_err(|_| RunError::Output)? {
                return Ok(CheckedReply {
                    status,
                    stdout,
                    matched,
                    only_line,
                    stderr_empty,
                });
            }
            thread::sleep(remaining.min(EXIT_CHECK_INTERVAL));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let status = child.wait();
        // A descendant could still hold a pipe open. Do not join the I/O threads
        // on refusal; they exit when their bounded I/O finishes or the pipe closes.
        if interrupted.is_some() && status.is_ok_and(crate::terminal_echo::was_interrupted) {
            return Err(RunError::Interrupted);
        }
    }
    result
}

fn remaining_time(
    deadline: Instant,
    interrupted: Option<&AtomicBool>,
) -> Result<Duration, RunError> {
    if interrupted.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(RunError::Interrupted);
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(RunError::Timeout);
    }
    Ok(remaining)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stand_in(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                "helper_io::tests::stand_in_child",
                "--nocapture",
            ])
            .env("CK_ACCOUNT_UNIT_HELPER_MODE", mode);
        command
    }

    #[test]
    #[ignore = "started by the bounded helper tests"]
    fn stand_in_child() {
        match std::env::var("CK_ACCOUNT_UNIT_HELPER_MODE").as_deref() {
            Ok("flood-stdout") => loop {
                io::stdout().write_all(&[b'x'; 4096]).unwrap();
            },
            Ok("flood-stderr") => loop {
                io::stderr().write_all(&[b'x'; 4096]).unwrap();
            },
            Ok("hang") => {
                if let Some(pid_path) = std::env::var_os("CK_ACCOUNT_UNIT_HELPER_PID") {
                    std::fs::write(pid_path, std::process::id().to_string()).unwrap();
                }
                loop {
                    thread::park();
                }
            }
            Ok("output-first") => {
                io::stdout().write_all(&vec![b'x'; 512 * 1024]).unwrap();
                io::stdout().flush().unwrap();
                io::stderr().write_all(&[b'e'; 48 * 1024]).unwrap();
                let mut payload = Vec::new();
                io::stdin().read_to_end(&mut payload).unwrap();
                assert_eq!(payload, vec![b'p'; 512 * 1024]);
            }
            _ => panic!("a bounded helper test should start this child"),
        }
    }

    #[test]
    fn refuses_helpers_that_flood_either_output_pipe() {
        for (mode, stream) in [("flood-stdout", "stdout"), ("flood-stderr", "stderr")] {
            let result = run_bounded(stand_in(mode), None, Duration::from_secs(5), None);
            assert!(matches!(result, Err(RunError::OutputLimit(s)) if s == stream));
        }
    }

    #[test]
    fn kills_and_reaps_a_helper_that_never_exits() {
        let dir = tempfile::tempdir().unwrap();
        let pid_path = dir.path().join("pid");
        let mut command = stand_in("hang");
        command.env("CK_ACCOUNT_UNIT_HELPER_PID", &pid_path);
        let result = run_bounded(command, None, Duration::from_secs(2), None);
        assert!(matches!(result, Err(RunError::Timeout)));
        let pid: u32 = std::fs::read_to_string(pid_path).unwrap().parse().unwrap();
        #[cfg(unix)]
        {
            let mut status = 0;
            // SAFETY: status is writable, and WNOHANG never blocks.
            let result = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
            assert_eq!(result, -1, "helper was not reaped");
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ECHILD)
            );
        }
        #[cfg(windows)]
        assert_ne!(pid, 0);
    }

    #[test]
    fn drains_output_while_writing_to_a_helper_that_reads_stdin_last() {
        let input = vec![b'p'; 512 * 1024];
        let (status, output) = run_bounded(
            stand_in("output-first"),
            Some(&input),
            Duration::from_secs(5),
            None,
        )
        .unwrap();
        assert!(status.success());
        assert!(output
            .windows(512 * 1024)
            .any(|window| window.iter().all(|&b| b == b'x')));
    }
}
