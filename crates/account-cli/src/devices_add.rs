//! `ck account devices add`: adds a new computer with the code that it shows, from a terminal.
//!
//! Connected Devices does everything: it finds the computer, checks that it's the person, and
//! goes on by itself after the yes. This program shows the question and passes the answer on.
//! Every way out of the question is a no, and it's passed on, too: otherwise the new computer
//! would wait until the question runs out.

use std::io::{self, Write};

use serde_json::{json, Map, Value};

use crate::{
    callosum_step::{self, CtrlC, StepFailure, PERSON_TIME, STEP_TIME},
    computer_add::{self, take_back_command, Row},
    device_scalar::validate_ulid,
    devices::{DevicesError, LiveTerminal, Terminal},
    flow, terminal_echo,
};

const NOT_ADDED: &str = "Not added. Nothing was changed.";
const TOO_OLD: &str = "Connected Devices on this computer can't do this yet. Run `ck upgrade`.";
const NO_ANSWER: &str = "Connected Devices doesn't answer right now. Try again in a minute.";
const UNREADABLE: &str =
    "Connected Devices gave an answer that this version can't read. Run `ck upgrade`.";
/// The first line of an error from a Connected Devices without these steps.
const UNKNOWN_COMMAND: &[&str] = &["ck-callosum: unknown command 'computer-add'"];
/// How many answers in a row may be missing before the watching ends.
const MISSED_ANSWERS: u32 = 60;

pub async fn run(code: Vec<String>, take_back: Option<String>) -> Result<(), DevicesError> {
    let add = |ctrl_c| Add {
        ctrl_c,
        terminal: LiveTerminal,
    };
    // `Io` on its own would read as a missing terminal.
    let ctrl_c = || CtrlC::take_over().map_err(DevicesError::Output);
    if let Some(request) = take_back {
        validate_ulid("id", &request).map_err(|_| {
            said("Give exactly what `ck account devices add` showed after --take-back.")
        })?;
        return add(ctrl_c()?).take_back(&request).await;
    }
    if !LiveTerminal.interactive() {
        return Err(DevicesError::NeedsTerminal);
    }
    add(ctrl_c()?).add(code.join(" ")).await
}

fn said(text: impl Into<String>) -> DevicesError {
    DevicesError::Usage(text.into())
}

fn show(text: &str) -> Result<(), DevicesError> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(DevicesError::Output)
}

/// Ends the program the way Ctrl-C does, after saying where things stand.
fn stop(text: &str) -> ! {
    cortexkit_cli_output::errln!("\n{text}");
    terminal_echo::end_by_interrupt();
}

enum Answer {
    Line(String),
    /// The input ended without an answer, or with more than a person would type.
    None,
    Interrupted,
}

/// What became of a question after a `confirm` that didn't bring a yes.
enum Settled {
    NotAdded,
    /// The yes had got through after all.
    GoesOn(Box<Row>),
    Unknown,
}

struct Add {
    ctrl_c: CtrlC,
    terminal: LiveTerminal,
}

impl Add {
    async fn step(&mut self, step: &str, input: &Value) -> Result<Map<String, Value>, StepFailure> {
        let limit = if step == "confirm" {
            PERSON_TIME
        } else {
            STEP_TIME
        };
        callosum_step::run(
            ["computer-add", step],
            input,
            limit,
            UNKNOWN_COMMAND,
            Some(&mut self.ctrl_c),
        )
        .await
    }

    /// Why a step didn't happen, for a person. The caller handles Ctrl-C itself.
    fn why(&self, failure: &StepFailure) -> String {
        match failure {
            StepFailure::TooOld => TOO_OLD.into(),
            StepFailure::Refused(refusal) | StepFailure::Unavailable(Some(refusal)) => {
                computer_add::refusal(refusal, self.terminal.now_ms())
            }
            StepFailure::Unavailable(None) | StepFailure::Interrupted => NO_ANSWER.into(),
            StepFailure::Unreadable => UNREADABLE.into(),
        }
    }

    async fn ask(&mut self, label: &str) -> Result<Answer, DevicesError> {
        show(label)?;
        // A read of the terminal can't be stopped. After Ctrl-C the program ends without it.
        let typed = tokio::task::spawn_blocking(|| flow::prompt_optional(""));
        tokio::select! {
            biased;
            () = self.ctrl_c.pressed() => Ok(Answer::Interrupted),
            typed = typed => Ok(match typed {
                Ok(Ok(Some(line))) => Answer::Line(line.to_string()),
                _ => Answer::None,
            }),
        }
    }

    async fn add(&mut self, mut code: String) -> Result<(), DevicesError> {
        if code.trim().is_empty() {
            // Nobody should type a code that nothing here can use.
            match self.step("read", &json!({})).await {
                Ok(answer) if answer.get("offered") == Some(&Value::Bool(false)) => {
                    return Err(said(computer_add::not_offered()));
                }
                Ok(_) => {}
                Err(StepFailure::Interrupted) => stop(NOT_ADDED),
                Err(failure) => return Err(said(self.why(&failure))),
            }
            code = match self
                .ask("Type the 12 digits that the new computer shows: ")
                .await?
            {
                Answer::Line(line) if !line.trim().is_empty() => line,
                Answer::Interrupted => stop(NOT_ADDED),
                _ => return Err(said(NOT_ADDED)),
            };
        }
        show("Looking for the computer…\n")?;
        let opened = match self.step("open", &json!({ "code": code })).await {
            Ok(opened) => Value::Object(opened),
            Err(StepFailure::Interrupted) => stop(
                "Stopped. Nothing was added. If you try again, use the code that the new computer shows then.",
            ),
            Err(failure) => return Err(said(self.why(&failure))),
        };
        let Some(row) = Row::read(&opened) else {
            if let Some(request) = opened["request"].as_str() {
                let _ = self.step("decline", &json!({ "request": request })).await;
            }
            return Err(said(format!("{UNREADABLE} {NOT_ADDED}")));
        };
        // The same code again, after the yes, only shows how far it is.
        if row.step == "asking" {
            self.question(row).await
        } else {
            self.follow(row).await
        }
    }

    async fn question(&mut self, mut row: Row) -> Result<(), DevicesError> {
        loop {
            let request = json!({ "request": row.request });
            let answer = match show(&row.question()) {
                Ok(()) => self.ask(row.prompt()).await,
                Err(error) => Err(error),
            };
            let agreed = match &answer {
                Ok(Answer::Line(line)) => row.agrees(line),
                _ => false,
            };
            if !agreed {
                // Whether Connected Devices hears the no or not: it changes nothing without a yes.
                let _ = self.step("decline", &request).await;
                match answer? {
                    Answer::Interrupted => stop(NOT_ADDED),
                    Answer::None => show("\n")?,
                    Answer::Line(_) => {}
                }
                return Err(said(NOT_ADDED));
            }
            show("Connected Devices now asks you to verify it's you, once: in its own window, or here in this terminal.\n")?;
            let failure = match self.step("confirm", &row.seen()).await {
                Ok(confirmed) => {
                    let confirmed = Row::read(&Value::Object(confirmed)).unwrap_or(row);
                    show(&format!(
                        "Adding {}… It goes on by itself, also if you stop watching with Ctrl-C.\n",
                        confirmed.quoted_name()
                    ))?;
                    return self.follow(confirmed).await;
                }
                Err(failure) => failure,
            };
            if let StepFailure::Refused(refusal) = &failure {
                let changed = (refusal.reason() == "changed")
                    .then(|| Row::read(&refusal.detail["add"]))
                    .flatten()
                    .filter(|changed| changed.step == "asking" && changed.request == row.request);
                if let Some(changed) = changed {
                    show("\nSomething changed in the meantime, so please read it once more.\n")?;
                    row = changed;
                    continue;
                }
            }
            let interrupted = matches!(failure, StepFailure::Interrupted);
            let why = self.why(&failure);
            let settled = self.settle(&row, &request).await;
            let unknown = || {
                format!(
                    "It isn't known whether {} was added. To make sure that it isn't, run `{}`.",
                    row.quoted_name(),
                    take_back_command(&row.request)
                )
            };
            return match settled {
                Settled::NotAdded if interrupted => stop(NOT_ADDED),
                Settled::NotAdded => Err(said(format!("{why} {NOT_ADDED}"))),
                Settled::GoesOn(row) if interrupted => stop(&goes_on(&row)),
                Settled::GoesOn(row) => self.follow(*row).await,
                Settled::Unknown if interrupted => stop(&unknown()),
                Settled::Unknown => Err(said(format!("{why} {}", unknown()))),
            };
        }
    }

    /// Says no after a `confirm` whose yes didn't arrive here, and believes only what Connected
    /// Devices says then: the yes can have got through all the same.
    async fn settle(&mut self, row: &Row, request: &Value) -> Settled {
        match self.step("decline", request).await {
            Ok(_) => return Settled::NotAdded,
            Err(StepFailure::Refused(refusal)) if refusal.reason() == "over" => {}
            Err(_) => return Settled::Unknown,
        }
        match self.step("read", &json!({})).await {
            Ok(answer) => match Row::find(&answer, &row.request) {
                None => Settled::NotAdded,
                Some(row) if matches!(row.step.as_str(), "asking" | "failed" | "taken_back") => {
                    Settled::NotAdded
                }
                Some(row) => Settled::GoesOn(Box::new(row)),
            },
            Err(_) => Settled::Unknown,
        }
    }

    /// Watches the computer until it's added. Nothing depends on this watching.
    async fn follow(&mut self, mut row: Row) -> Result<(), DevicesError> {
        let mut missed = 0;
        loop {
            match row.step.as_str() {
                "added" => return show(&row.added(self.terminal.now_ms())),
                "failed" => return Err(said(row.failure(self.terminal.now_ms()))),
                "taking_back" | "taken_back" => {
                    return Err(said(format!("{} was taken back.", row.quoted_name())));
                }
                // An unknown step is a way there, too.
                _ => {}
            }
            tokio::select! {
                biased;
                () = self.ctrl_c.pressed() => stop(&goes_on(&row)),
                () = self.terminal.wait(1) => {}
            }
            let found = match self.step("read", &json!({})).await {
                Ok(answer) => Row::find(&answer, &row.request),
                Err(StepFailure::Interrupted) => stop(&goes_on(&row)),
                // It may be restarting, and goes on by itself after that.
                Err(_) => None,
            };
            match found {
                Some(found) => {
                    missed = 0;
                    row = found;
                }
                None if missed < MISSED_ANSWERS => missed += 1,
                None => {
                    return Err(said(format!(
                        "Connected Devices doesn't say any more how far it is. {}",
                        goes_on(&row)
                    )));
                }
            }
        }
    }

    async fn take_back(&mut self, request: &str) -> Result<(), DevicesError> {
        let failure = match self.step("take-back", &json!({ "request": request })).await {
            Ok(answer) => {
                let answer = Value::Object(answer);
                let name = computer_add::quoted(answer["name"].as_str().unwrap_or_default());
                return show(&if answer["step"] == "taken_back" {
                    format!("{name} is taken back. It has no access to your account.\n")
                } else {
                    format!("{name} is being taken back. This computer lets it in no more. CortexKit is still being told, and that goes on by itself.\n")
                });
            }
            Err(failure) => failure,
        };
        let reason = match &failure {
            StepFailure::Refused(refusal) => refusal.reason(),
            _ => "",
        };
        Err(said(match (&failure, reason) {
            (StepFailure::Interrupted, _) => {
                stop("It isn't known whether it was taken back. Run the same command again.")
            }
            (_, "over") => {
                "There's nothing to take back any more. To see your computers, run `ck account devices list`.".into()
            }
            // Its sentence says what to do instead.
            (_, "already_joined") | (StepFailure::TooOld, _) => self.why(&failure),
            _ => format!("{} It wasn't taken back.", self.why(&failure)),
        }))
    }
}

fn goes_on(row: &Row) -> String {
    format!(
        "Adding {} goes on by itself. To take it back, run `{}`.",
        row.quoted_name(),
        take_back_command(&row.request)
    )
}
