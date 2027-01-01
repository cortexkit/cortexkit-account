//! Runs one step of `ck callosum` for a command that a person watches: Ctrl-C ends the wait,
//! and a refusal keeps the reason, the message and the details that Connected Devices sent.
//!
//! The steps are called like those in `connected_devices.rs`: JSON on stdin and stdout, exit
//! code 0 for success, 3 for a refusal and 4 for "not available right now".

use std::{
    future::pending,
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::{
    client::is_printable_code,
    display,
    helper::Helper,
    helper_io::{run_command, RunError},
    terminal_echo::{self, ForegroundInterrupt},
};

/// Time for a step that asks nobody.
pub(crate) const STEP_TIME: Duration = Duration::from_secs(120);
/// Time for a step in which Connected Devices asks the person. It gives up by itself after five
/// minutes, and only its own answer tells whether the person said yes.
pub(crate) const PERSON_TIME: Duration = Duration::from_secs(10 * 60);

/// Ctrl-C belongs to the command as long as this exists.
pub(crate) struct CtrlC {
    #[cfg(unix)]
    presses: tokio::signal::unix::Signal,
    #[cfg(windows)]
    presses: tokio::signal::windows::CtrlC,
    foreground: ForegroundInterrupt,
}

impl CtrlC {
    pub(crate) fn take_over() -> io::Result<Self> {
        Ok(Self {
            presses: terminal_echo::interrupts()?,
            foreground: ForegroundInterrupt::take_over(),
        })
    }

    /// A press between two waits isn't lost: the next wait ends with it at once.
    pub(crate) async fn pressed(&mut self) {
        if self.presses.recv().await.is_none() {
            pending::<()>().await;
        }
        self.foreground.received();
    }
}

/// What Connected Devices answered instead of a result. Newer versions can add members.
#[derive(Debug, Default)]
pub(crate) struct Refusal {
    pub code: String,
    message: String,
    pub detail: Value,
}

impl Refusal {
    fn read(stdout: &[u8]) -> Option<Self> {
        let mut reply: Value = serde_json::from_slice(stdout).ok()?;
        let error = reply.get_mut("error")?;
        Some(Self {
            code: error.get("code")?.as_str()?.to_owned(),
            message: error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            detail: error.get_mut("detail").map(Value::take).unwrap_or_default(),
        })
    }

    /// `detail.reason` is the more exact name. Not every refusal has it.
    pub(crate) fn reason(&self) -> &str {
        self.detail
            .get("reason")
            .and_then(Value::as_str)
            .filter(|reason| is_printable_code(reason))
            .unwrap_or(&self.code)
    }

    pub(crate) fn retry_after_s(&self) -> Option<u64> {
        self.detail.get("retry_after_s")?.as_u64()
    }

    /// The account service refused because of too many tries, and Connected Devices passed it on.
    pub(crate) fn too_many_tries(&self) -> bool {
        self.detail.get("cloud_code").and_then(Value::as_str) == Some("rate_limited")
            || self.detail.get("http_status").and_then(Value::as_u64) == Some(429)
    }

    pub(crate) fn message(&self) -> Option<String> {
        printable(&self.message)
    }
}

/// A sentence from Connected Devices, safe to print, or nothing if it is empty.
pub(crate) fn printable(message: &str) -> Option<String> {
    let text = display::text(message, 512);
    (!text.trim().is_empty()).then_some(text)
}

#[derive(Debug)]
pub(crate) enum StepFailure {
    /// The person pressed Ctrl-C. Connected Devices may have received the step.
    Interrupted,
    /// This Connected Devices doesn't know the step, so it did nothing.
    TooOld,
    Refused(Refusal),
    /// Without a refusal nobody knows how far the step came.
    Unavailable(Option<Refusal>),
    /// It answered, but not in a form that this version can read.
    Unreadable,
}

/// Runs `ck callosum <args>`. `unknown` is the first line that a Connected Devices without the
/// step prints; it is empty for a step that must exist because an earlier one did.
pub(crate) async fn run(
    args: [&str; 2],
    input: &Value,
    limit: Duration,
    unknown: &'static [&'static str],
    ctrl_c: Option<&mut CtrlC>,
) -> Result<Map<String, Value>, StepFailure> {
    let mut command = Helper::Ck
        .command()
        .map_err(|_| StepFailure::Unavailable(None))?;
    command.arg("callosum").args(args);
    let input = Zeroizing::new(input.to_string().into_bytes());
    let interrupted = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&interrupted);
    let mut running = tokio::task::spawn_blocking(move || {
        run_command(command, Some(&input), limit, None, unknown, Some(&stop))
    });
    let pressed = async {
        match ctrl_c {
            Some(ctrl_c) => ctrl_c.pressed().await,
            None => pending().await,
        }
    };
    let reply = tokio::select! {
        biased;
        () = pressed => {
            interrupted.store(true, Ordering::Relaxed);
            // The worker ends the helper and waits for it, so none is left behind.
            let _ = running.await;
            return Err(StepFailure::Interrupted);
        }
        reply = &mut running => reply.map_err(|_| StepFailure::Unavailable(None))?,
    };
    let reply = match reply {
        Ok(reply) => reply,
        Err(RunError::Interrupted) => return Err(StepFailure::Interrupted),
        // A version that doesn't know the step ends before it reads the input.
        Err(RunError::Input) if !unknown.is_empty() => return Err(StepFailure::TooOld),
        Err(_) => return Err(StepFailure::Unavailable(None)),
    };
    // A terminal can deliver Ctrl-C to the helper before this program sees it.
    if terminal_echo::was_interrupted(reply.status) {
        return Err(StepFailure::Interrupted);
    }
    match reply.status.code() {
        Some(0) => serde_json::from_slice(&reply.stdout).map_err(|_| StepFailure::Unreadable),
        Some(code @ (3 | 4)) => Err(match Refusal::read(&reply.stdout) {
            Some(refusal) if code == 3 => StepFailure::Refused(refusal),
            Some(refusal) => StepFailure::Unavailable(Some(refusal)),
            None => StepFailure::Unreadable,
        }),
        Some(1) if reply.stdout.is_empty() && reply.matched => Err(StepFailure::TooOld),
        _ => Err(StepFailure::Unavailable(None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_keeps_its_reason_time_and_printable_message() {
        let refusal = Refusal::read(
            br#"{"error":{"code":"fed_computer_add_refused","message":"New\u001b[2J words","new":1,
                "detail":{"reason":"later_reason","retry_after_s":90,"other":[]}}}"#,
        )
        .unwrap();
        assert_eq!(refusal.reason(), "later_reason");
        assert_eq!(refusal.retry_after_s(), Some(90));
        assert_eq!(refusal.message().as_deref(), Some("New[2J words"));
        let plain = Refusal::read(br#"{"error":{"code":"fed_not_ready"}}"#).unwrap();
        assert_eq!(plain.reason(), "fed_not_ready");
        assert_eq!(plain.message(), None);
        assert!(Refusal::read(b"[]").is_none());
    }
}
