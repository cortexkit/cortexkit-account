//! The two halves of a pair are approved together, but each can leave the account by itself. A
//! run that already collected the account key must not lose a key that works, and must not call
//! a key a success that was removed.

use super::account_key::{without_a_usable_temp_folder, OTHER_HALF_MISSING};
use super::finish::{assert_sample, collected, key_works, quiet, run_quiet, status_json};
use super::resume::join_is_over;
use super::start_again::{resumed, vault_keys};
use super::*;
use cortexkit_account_cli::{
    client::ClientError,
    devices::{DevicesError, Terminal},
};
use std::sync::atomic::AtomicUsize;

const NOTHING: &str =
    "This computer has no request to go on with. Run `ck account login` to sign in.";

fn key_is(code: &str) -> Step {
    Step::new("POST", "/v1/machine/token/challenge", Value::Null).refusal(401, code)
}

fn cancelled_view(replay: &PairReplay) -> Value {
    let mut view = replay.active_view();
    view["state"] = json!("cancelled");
    view
}

/// A pair that waits for Connected Devices after its account key was collected.
fn waiting(steps: impl FnOnce(&PairReplay) -> Vec<Step>) -> (PairReplay, StandIn, String) {
    let replay = PairReplay::new();
    let server = StandIn::new(steps(&replay));
    replay.store_pending(&server.base);
    let key_id = collected(&replay);
    (replay, server, key_id)
}

/// The key is a computer of its own by now, whatever the account says about the request.
/// Dropping the request without saving the key would sign this computer out for good.
#[test]
fn a_working_key_is_kept_when_only_connected_devices_was_removed() {
    for (none, resume) in [(false, false), (true, false), (false, true)] {
        let (replay, server, key_id) = waiting(|replay| {
            let mut steps = Vec::from(key_works(replay));
            steps.extend(key_works(replay));
            steps.extend(key_works(replay));
            steps
        });
        let lost = if none {
            step("status", Value::Null, json!({"state": "none"}))
        } else {
            join_is_over(&replay)
        };
        let script = vec![
            lost.clone(),
            lost,
            replay.material("https://rdv.cortexkit.io"),
            cancel(),
        ];
        let mut command = without_a_usable_temp_folder(replay.command(&server.base, script, None));
        if resume {
            command.arg("--resume");
        }
        let missing = refused("connected_devices_refused", OTHER_HALF_MISSING);
        Stream::start(&mut command).finish(vec![resumed(), missing], 3);
        replay.finish_script();
        assert!(!replay.run.paths.enrollment.exists());
        let machine = Machine::load(&replay.run.paths.machine).unwrap();
        assert_eq!(machine.key_id.as_deref(), Some(key_id.as_str()));

        // The next login finds an ordinary computer of the account.
        let output = replay
            .cli(&server.base)
            .arg("login")
            .env("CK_BIN", &replay.ck)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        server.finish();
        assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID]));
    }
}

/// The account installed the key, but its answer never arrived here, and then the request ended.
/// Only the request names the key then, so it goes only when the account says that the key is
/// gone, too.
#[test]
fn a_key_whose_answer_was_lost_outlives_its_request() {
    let lost = || {
        let replay = PairReplay::new();
        let [poll, proof, collect] = replay.collect_steps();
        (replay, vec![poll, proof, collect.disconnect()])
    };
    let after = |answer: &str| {
        let (replay, mut steps) = lost();
        steps.push(replay.poll(cancelled_view(&replay)));
        // A key that works is asked for once more, before Connected Devices is asked.
        let mut script = vec![replay.status("active")];
        match answer {
            "works" => {
                steps.extend(key_works(&replay));
                steps.extend(key_works(&replay));
                script.extend([
                    join_is_over(&replay),
                    replay.material("https://rdv.cortexkit.io"),
                    cancel(),
                ]);
            }
            "gone" => steps.push(key_is("machine_not_found")),
            "silent" => steps.push(key_is("machine_not_found").disconnect()),
            _ => steps.push(key_is("machine_not_found").status(500)),
        }
        let server = StandIn::new(steps);
        replay.store_pending(&server.base);
        run_quiet(&replay, &server, vec![replay.adopt()], "unfinished");
        let mut command = replay.command(&server.base, script, None);
        let output = output_of(command.arg("--resume"));
        replay.finish_script();
        server.finish();
        let machine = Machine::load(&replay.run.paths.machine).unwrap();
        let waits = replay.run.paths.enrollment.exists();
        (
            String::from_utf8(output.stdout).unwrap(),
            machine.key_id,
            waits,
        )
    };

    let (lines, key_id, waits) = after("works");
    assert!(lines.contains("connected_devices_refused"), "{lines}");
    assert!(key_id.is_some() && !waits);

    let (lines, key_id, waits) = after("gone");
    assert!(lines.contains("enrollment_cancelled"), "{lines}");
    assert!(key_id.is_none() && !waits);

    // The code alone, in the answer of a service that failed, isn't the service's word.
    for answer in ["silent", "failed"] {
        let (lines, key_id, waits) = after(answer);
        assert!(
            key_id.is_none() && waits,
            "nobody knows whether the key works: {answer}: {lines}"
        );
    }
}

/// Takes no time to wait, and keeps why the person was told that there is no answer.
#[derive(Default)]
struct Reasons(Mutex<Vec<&'static str>>, AtomicUsize);

impl Terminal for Reasons {
    fn prompt(&self, _: &str) -> Result<String, DevicesError> {
        Err(DevicesError::NeedsTerminal)
    }
    fn now_ms(&self) -> u64 {
        machine::now_ms()
    }
    async fn wait(&self, _: u64) {
        crate::count_wait(&self.1);
    }
    fn enrollment_progress(
        &self,
        progress: machine::EnrollmentProgress<'_>,
    ) -> Result<(), machine::Error> {
        if let machine::EnrollmentProgress::NoAnswer(cause) = progress {
            self.0.lock().unwrap().push(match cause {
                ClientError::Transport(_) => "no connection",
                _ => "account paused",
            });
        }
        Ok(())
    }
}

#[tokio::test]
async fn unavailable_challenge_does_not_end_the_wait_for_connected_devices() {
    let (replay, server, _) = waiting(|replay| {
        let mut steps = vec![
            Step::new("POST", "/v1/machine/token/challenge", Value::Null)
                .refusal(503, "account_check_unavailable")
                .header("Retry-After", "60"),
        ];
        steps.extend(key_works(replay));
        steps
    });
    let join = replay.replay.join(false, vec!["active"]);
    join.adopted.lock().unwrap().push(replay.handoff());
    Machine::load(&replay.run.paths.machine)
        .unwrap()
        .wait_for_join(
            &server.client(),
            &crate::VectorSigner(replay.key()),
            &replay.run.paths.enrollment,
            &Reasons::default(),
            &join,
        )
        .await
        .unwrap();
    assert!(!replay.run.paths.enrollment.exists());
    server.finish();
}

#[tokio::test]
async fn a_collected_key_gets_fresh_challenges_after_busy_and_lost_replies() {
    let (replay, server, _) = waiting(|replay| {
        let attempt = |nonce| {
            let [mut challenge, exchange] = key_works(replay);
            let claims = challenge.reply["challenge"]
                .as_str()
                .unwrap()
                .split_once('.')
                .unwrap()
                .0;
            let fresh = format!("{claims}.{}", URL_SAFE_NO_PAD.encode([nonce; 32]));
            challenge.reply["challenge"] = json!(fresh);
            [
                challenge,
                exchange.expect(move |req| assert!(req.body()["challenge"] == fresh)),
            ]
        };
        let [first, busy] = attempt(3);
        let [second, lost] = attempt(4);
        let [third, success] = attempt(5);
        vec![
            first,
            busy.refusal(429, "rate_limited"),
            second,
            lost.disconnect(),
            third,
            success,
        ]
    });
    let join = replay.replay.join(false, vec!["active"]);
    join.adopted.lock().unwrap().push(replay.handoff());
    let reasons = Reasons::default();
    let result = Machine::load(&replay.run.paths.machine)
        .unwrap()
        .wait_for_join(
            &server.client(),
            &crate::VectorSigner(replay.key()),
            &replay.run.paths.enrollment,
            &reasons,
            &join,
        )
        .await;
    assert!(
        result.is_ok(),
        "a transient key check must not stop the wait"
    );
    assert!(!replay.run.paths.enrollment.exists());
    server.finish();
}

/// The request can be read while its key can't be collected. The person hears once why nothing
/// goes on, and again only when the reason is another one.
#[tokio::test]
async fn a_missing_answer_is_told_once_for_each_reason() {
    let replay = PairReplay::new();
    let paused = || {
        let [poll, proof, collect] = replay.collect_steps();
        let collect = Step::new("POST", collect.path, Value::Null);
        [poll, proof, collect.refusal(403, "account_not_active")]
    };
    let mut steps = Vec::from(paused());
    steps.extend(paused());
    steps.push(replay.pending_poll().disconnect());
    steps.push(replay.pending_poll().refusal(403, "account_not_active"));
    steps.extend(replay.collect_steps());
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    // One look at Connected Devices comes before each of the five tries.
    let mut states = vec!["pending"; 5];
    states.push("active");
    let join = replay.replay.join(false, states);
    let reasons = Reasons::default();
    Machine::load(&replay.run.paths.machine)
        .unwrap()
        .wait_for_join(
            &server.client(),
            &crate::VectorSigner(replay.key()),
            &replay.run.paths.enrollment,
            &reasons,
            &join,
        )
        .await
        .unwrap();
    server.finish();
    assert_eq!(
        *reasons.0.lock().unwrap(),
        ["account paused", "no connection", "account paused"]
    );
}

/// A login in the foreground waits for Connected Devices without an end. It keeps this computer's
/// lock meanwhile, so it has to notice by itself that there is nothing left to wait for.
#[tokio::test]
async fn a_wait_for_connected_devices_ends_when_the_key_or_the_account_is_gone() {
    for resumed in [false, true] {
        for deleted in [false, true] {
            let replay = PairReplay::new();
            let mut steps = vec![];
            if !resumed {
                steps.extend(replay.collect_steps());
            }
            // After the first pause the key still works, after the second it doesn't.
            steps.extend(key_works(&replay));
            steps.push(if deleted {
                key_is("account_deleted").status(403)
            } else {
                key_is("machine_revoked")
            });
            let server = StandIn::new(steps);
            replay.store_pending(&server.base);
            let join = replay.replay.join(false, vec!["pending"]);
            if resumed {
                collected(&replay);
                join.adopted.lock().unwrap().push(replay.handoff());
            }
            let error = Machine::load(&replay.run.paths.machine)
                .unwrap()
                .wait_for_join(
                    &server.client(),
                    &crate::VectorSigner(replay.key()),
                    &replay.run.paths.enrollment,
                    &Reasons::default(),
                    &join,
                )
                .await
                .unwrap_err();
            server.finish();
            let gone = deletion::TerminalRefusal::from_error(&error);
            assert_eq!(gone.is_some(), deleted, "{error}");
            assert_eq!(machine::key_was_removed(&error), !deleted, "{error}");
            // The key proves the deletion, but cleanup still needs to know which join to stop.
            assert_eq!(replay.run.paths.enrollment.exists(), deleted);
            let saved = Machine::load(&replay.run.paths.machine).unwrap();
            assert!(saved.key_id.is_some());
        }
    }
}

/// The service refused the first question for the account key, so it gave out none. When the
/// request is over then, that is final without asking for a key.
#[tokio::test]
async fn a_refused_collection_leaves_no_doubt_about_the_key() {
    let replay = PairReplay::new();
    let [poll, proof, collect] = replay.collect_steps();
    let refused = Step::new("POST", collect.path, Value::Null).refusal(403, "account_not_active");
    let over = replay.poll(cancelled_view(&replay));
    let server = StandIn::new(vec![poll, proof, refused, over]);
    replay.store_pending(&server.base);
    let error = Machine::load(&replay.run.paths.machine)
        .unwrap()
        .wait_for_join(
            &server.client(),
            &crate::VectorSigner(replay.key()),
            &replay.run.paths.enrollment,
            &Reasons::default(),
            &replay.replay.join(false, vec!["pending"]),
        )
        .await
        .unwrap_err();
    server.finish();
    assert!(
        matches!(error, machine::Error::EnrollmentCancelled),
        "{error}"
    );
    assert!(!replay.run.paths.enrollment.exists());
}

/// Connected Devices is there, but the account key was removed. That is a removed computer,
/// whatever Connected Devices says.
#[test]
fn a_removed_key_is_never_reported_as_done() {
    for code in ["machine_revoked", "machine_not_found"] {
        for active in [true, false] {
            let (replay, server, key_id) = waiting(|_| vec![key_is(code), key_is(code)]);
            let status = if active {
                replay.status("active")
            } else {
                join_is_over(&replay)
            };
            let mut command = replay.command(&server.base, vec![status], None);
            command.arg("--resume");
            Stream::start(&mut command).finish(
                vec![
                    resumed(),
                    caused(
                        refused("nothing_to_resume", NOTHING),
                        "nothing_to_resume",
                        "not_found",
                        None,
                    ),
                ],
                1,
            );
            replay.finish_script();
            server.finish();
            assert!(!replay.run.paths.enrollment.exists());
            let machine = Machine::load(&replay.run.paths.machine).unwrap();
            assert_eq!(machine.key_id.as_deref(), Some(key_id.as_str()));
        }

        // The quiet run says the same without changing anything.
        let (replay, server, _) =
            waiting(|replay| vec![replay.poll(replay.active_view()), key_is(code)]);
        let saved = fs::read(&replay.run.paths.enrollment).unwrap();
        run_quiet(&replay, &server, vec![replay.status("active")], "cancelled");
        assert_eq!(fs::read(&replay.run.paths.enrollment).unwrap(), saved);
        server.finish();
    }
}

/// Without --resume the run goes on with a new sign-in, as for every removed computer.
#[test]
fn a_removed_key_leads_to_a_new_sign_in_in_the_same_run() {
    let start = || {
        Step::new("POST", "/v1/machine/enroll/start", Value::Null)
            .refusal(503, "authentication_unavailable")
    };
    let (replay, server, _) = waiting(|_| {
        vec![
            key_is("machine_revoked"),
            key_is("machine_revoked"),
            start(),
        ]
    });
    let mut script = vec![replay.status("active")];
    let mut material = replay.material(&server.base);
    material["input"]["machine_key_id"] = json!("signing:ck-account-machine:2");
    script.extend([material, cancel()]);
    let output = output_of(&mut replay.command(&server.base, script, Some(ACCOUNT)));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(shown.contains("[authentication_unavailable]"), "{shown}");
    replay.finish_script();
    server.finish();

    // Without somebody who can confirm the account, no sign-in starts.
    let (replay, server, _) =
        waiting(|_| vec![key_is("machine_revoked"), key_is("machine_revoked")]);
    let script = vec![replay.status("active")];
    let needs_account = machine::Error::NeedsAccount.to_string();
    Stream::start(&mut replay.command(&server.base, script, None))
        .finish(vec![resumed(), refused("needs_account", &needs_account)], 1);
    replay.finish_script();
    server.finish();
}

#[test]
fn nothing_changes_while_it_is_unknown_whether_the_key_works() {
    let unchanged = |replay: &PairReplay, files: &[Vec<u8>; 2]| {
        let paths = &replay.run.paths;
        assert_eq!(fs::read(&paths.enrollment).unwrap(), files[0]);
        assert_eq!(fs::read(&paths.machine).unwrap(), files[1]);
    };
    let files = |replay: &PairReplay| {
        let paths = &replay.run.paths;
        [&paths.enrollment, &paths.machine].map(|path| fs::read(path).unwrap())
    };
    for lost in [true, false] {
        let answer = move || {
            let step = Step::new("POST", "/v1/machine/token/challenge", Value::Null);
            if lost {
                step.disconnect()
            } else {
                step.refusal(403, "account_not_active")
            }
        };
        let (replay, server, _) =
            waiting(|replay| vec![replay.poll(replay.active_view()), answer()]);
        let before = files(&replay);
        let output = quiet(&replay, &server, vec![replay.status("active")])
            .output()
            .unwrap();
        assert_sample("unfinished", output);
        unchanged(&replay, &before);
        server.finish();

        // Connected Devices says that the join is over. That alone decides nothing.
        let (replay, server, _) = waiting(|_| vec![answer()]);
        let before = files(&replay);
        let output = replay
            .command(&server.base, vec![join_is_over(&replay)], None)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        unchanged(&replay, &before);
        server.finish();
    }
}

/// Renewing the token refuses a cancelled request, where reading it would show its state.
#[test]
fn a_cancelled_request_with_an_old_token_is_dropped_without_connected_devices() {
    let old_token = |replay: &PairReplay| {
        let path = &replay.run.paths.enrollment;
        let mut pending = enrollment_state::load(path).unwrap().unwrap();
        pending.token_expires_at_ms = Some(1);
        enrollment_state::save(path, &pending).unwrap();
    };
    let renewal = |replay: &PairReplay, status, code| {
        let id = replay.registered()["enrollment"]["enrollment_id"].clone();
        let path = format!(
            "/v1/machine/enrollments/{}/proof/challenge",
            id.as_str().unwrap()
        );
        Step::new("POST", path, Value::Null).refusal(status, code)
    };
    let not_running = |replay: &PairReplay| {
        join_error("adopt", replay.handoff(), 4, "not_running", "not running")
    };
    use machine::Error::{EnrollmentCancelled, EnrollmentMissing};
    for (status, code, ended) in [
        (409, "enrollment_cancelled", EnrollmentCancelled),
        (404, "enrollment_not_found", EnrollmentMissing),
    ] {
        let replay = PairReplay::new();
        let server = StandIn::new(vec![renewal(&replay, status, code)]);
        replay.store_pending(&server.base);
        old_token(&replay);
        let ended = ended.to_string();
        // Only after a cancellation the account makes the next request wait.
        assert_eq!(ended.contains("24 hours"), status == 409);
        let script = vec![not_running(&replay)];
        Stream::start(replay.command(&server.base, script, None).arg("--resume")).finish(
            vec![
                resumed(),
                caused(
                    refused("enrollment_cancelled", &ended),
                    if status == 409 {
                        "enrollment_cancelled_wait"
                    } else {
                        "enrollment_missing"
                    },
                    if status == 409 { "wait" } else { "not_found" },
                    if status == 409 { Some("yes") } else { None },
                ),
            ],
            3,
        );
        assert!(!replay.run.paths.enrollment.exists(), "{code}");
        Stream::start(replay.command(&server.base, vec![], None).arg("--resume")).finish(
            vec![caused(
                refused("nothing_to_resume", NOTHING),
                "nothing_to_resume",
                "not_found",
                None,
            )],
            1,
        );
        server.finish();
    }

    let replay = PairReplay::new();
    let server = StandIn::new(vec![renewal(&replay, 503, "approval_unavailable")]);
    replay.store_pending(&server.base);
    old_token(&replay);
    let output = replay
        .command(&server.base, vec![not_running(&replay)], None)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(replay.run.paths.enrollment.exists());
    server.finish();
}

/// An account that isn't usable for a while can be again, so the request keeps waiting. A pair
/// that the account doesn't have any more is over.
#[test]
fn programs_learn_whether_an_unanswered_pair_can_still_go_on() {
    for (status, code, finish, state) in [
        (403, "account_not_active", "waiting_held", "status_unknown"),
        (404, "enrollment_not_found", "cancelled", "status_cancelled"),
    ] {
        let replay = PairReplay::new();
        let refusal = || replay.pending_poll().refusal(status, code);
        let server = StandIn::new(vec![refusal(), refusal()]);
        replay.store_pending(&server.base);
        let saved = fs::read(&replay.run.paths.enrollment).unwrap();
        run_quiet(&replay, &server, vec![], finish);
        status_json(&replay, &server, state);
        assert_eq!(fs::read(&replay.run.paths.enrollment).unwrap(), saved);
        server.finish();
    }
}

/// These commands only read the request, which doesn't tell whether the account key or
/// Connected Devices still works. So they claim neither, and both say the same.
#[test]
fn the_commands_that_only_read_leave_open_which_half_works() {
    let stderr = |output: std::process::Output| String::from_utf8(output.stderr).unwrap();
    for (view, sentence) in [
        ("cancelled", "This computer's request is over, but a part of it may still work. Run `ck account login --pair` to see what is left."),
        ("active", "This computer was approved, but hasn't finished joining yet. Run `ck account login --pair` to finish it, or to see what is missing."),
        ("none", "The request of this computer couldn't be checked now. A part of it may work already. Run `ck account login --pair` to see which parts work, and to finish the rest."),
    ] {
        let (replay, server, _) = waiting(|replay| {
            let answer = || match view {
                "cancelled" => replay.poll(cancelled_view(replay)),
                "active" => replay.poll(replay.active_view()),
                _ => replay.pending_poll().refusal(500, "internal_error"),
            };
            let mut answers = vec![answer(), answer()];
            if view == "none" {
                answers.push(answer());
            }
            answers
        });
        let status = output_of(replay.cli(&server.base).arg("status"));
        assert_eq!(status.status.code(), Some(0), "{status:?}");
        assert_eq!(
            String::from_utf8(status.stdout).unwrap(),
            format!("{sentence}\n")
        );
        let list = output_of(replay.cli(&server.base).args(["devices", "list"]));
        assert_eq!(list.status.code(), Some(1), "{list:?}");
        assert_eq!(stderr(list), format!("ck account: {sentence}\n"));
        if view == "none" {
            status_json(&replay, &server, "status_unknown");
        }
        server.finish();
    }
}

pub(super) fn withdraw(
    replay: &PairReplay,
    server: &StandIn,
    script: Vec<Value>,
) -> std::process::Output {
    fs::write(replay.script_path(), json!(script).to_string()).unwrap();
    let mut child = replay
        .cli(&server.base)
        .args(["devices", "cancel"])
        .env("CK_BIN", &replay.ck)
        .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A run that refuses early may not read this.
    let _ = child.stdin.take().unwrap().write_all(b"y\n");
    let output = finished(child);
    replay.finish_script();
    output
}

/// A pair is withdrawn whole, and Connected Devices drops the join that belongs to it.
#[test]
fn a_waiting_pair_is_withdrawn_on_its_own_computer() {
    let replay = PairReplay::new();
    let name = "after approval: machine collect challenge";
    let recorded = replay.replay.case(name);
    // The recorded proof was asked for a collection. Only its purpose differs here.
    let challenge = s(&recorded["reply"], "body").replace("collect", "withdraw");
    let mut view = replay.registered()["enrollment"].clone();
    view["state"] = json!("cancelled");
    let route = format!("/v1/machine/enrollments/{}", s(&view, "enrollment_id"));
    let server = StandIn::new(vec![
        Step::new("POST", format!("{route}/proof/challenge"), Value::Null)
            .raw_reply(challenge)
            .expect(|request| assert_eq!(request.body(), &json!({"purpose": "withdraw"}))),
        Step::new(
            "POST",
            format!("{route}/cancel"),
            // The seconds say when to read the status again, not when to ask again.
            json!({"enrollment": view, "retry_after_s": 60}),
        ),
    ]);
    replay.store_pending(&server.base);
    let script = vec![replay.status("pending"), replay.cancel_own()];
    let before = machine::now_ms();
    let output = withdraw(&replay, &server, script);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(shown.contains("This computer's request was cancelled. It can ask again in 24 hours."));
    let note: Value =
        serde_json::from_slice(&fs::read(super::cooldown::note_path(&replay)).unwrap()).unwrap();
    assert_eq!(note["account"], ACCOUNT);
    let until = note["until_ms"].as_u64().unwrap();
    let delay = 24 * 3600 * 1000;
    assert!((before + delay..=machine::now_ms() + delay).contains(&until));
    assert!(!replay.run.paths.enrollment.exists());
    Stream::start(replay.command(&server.base, vec![], None).arg("--resume")).finish(
        vec![caused(
            refused("nothing_to_resume", NOTHING),
            "nothing_to_resume",
            "not_found",
            None,
        )],
        1,
    );
    server.finish();
}

/// The account key is in the account already, so nothing is left to withdraw, and the saved
/// request is the only place that names that key.
#[test]
fn a_pair_that_was_let_in_is_not_withdrawn() {
    let (replay, server, _) = waiting(|_| vec![]);
    let saved = fs::read(&replay.run.paths.enrollment).unwrap();
    let output = withdraw(&replay, &server, vec![]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let shown = String::from_utf8_lossy(&output.stderr);
    assert!(shown.contains("was let in already"), "{shown}");
    assert_eq!(fs::read(&replay.run.paths.enrollment).unwrap(), saved);
    server.finish();
}
