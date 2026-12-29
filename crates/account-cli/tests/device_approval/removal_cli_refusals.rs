use super::*;

const CHANGED: &str =
    "What would be removed has changed. Nothing was removed. Run the command again to review it.";
const TARGET_GONE: &str = "The account entry of Build server is already gone. Another entry of that computer may still be there. Check with `ck callosum devices list`.";
const REVOKED: &str = "This computer was removed from your account, so it cannot remove another one. This command did not remove Build server.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Start,
    Challenge,
    Decision,
}

fn refusal_steps(ceremony: &Ceremony, phase: Phase, status: u16, reply: &str) -> Vec<Step> {
    let (mut steps, answer) = match phase {
        Phase::Start => (
            discovery(TARGET),
            Step::new("POST", START, Value::Null).expect(|req| {
                assert!(req.bearer() == Some(WORKER_JWT));
                assert!(
                    req.body()["target"] == json!({"account": ACCOUNT, "key_id": OTHER_KEY_ID})
                );
            }),
        ),
        Phase::Challenge => {
            let mut steps = ceremony.through_completion(TARGET, PAIRED);
            steps.extend(reexchange());
            (steps, ceremony.challenge(Value::Null))
        }
        Phase::Decision => {
            let (steps, challenge) = decision_steps(ceremony, TARGET, PAIRED, PAIRED);
            (steps, decision_step(Value::Null, &challenge))
        }
    };
    steps.push(answer.status(status).raw_reply(reply));
    steps
}

fn run_refusal(steps: Vec<Step>, phase: Phase) -> Run {
    let run = run_cli(
        steps,
        &[TARGET, "--method", "email"],
        Input::Pipe,
        HandoffMode::Paste,
        &format!("{CODE}\n"),
    );
    run.counts(
        1,
        match phase {
            Phase::Start => [1, 0, 0, 0, 0, 0, 0],
            Phase::Challenge => [1, 1, 1, 1, 0, 0, 0],
            Phase::Decision => [1, 1, 1, 1, 1, 0, 0],
        },
    );
    assert_eq!(run.signatures, usize::from(phase == Phase::Decision));
    if phase == Phase::Start {
        run.omits("/v1/machine/enroll?");
    }
    no_advice(&run);
    run
}

#[test]
fn refusal_rows_keep_their_exit_text_and_phase_without_restarting() {
    use cortexkit_account_cli::deletion::{DELETED_MESSAGE, PENDING_MESSAGE};
    const TOO_OLD: &str =
        "The confirmation does not fit or is too old. Nothing was removed. Run the command again.";
    const USED: &str = "The confirmation was already used. Check `ck account devices list` first.";
    const UNSUPPORTED: &str = "The service does not support this removal now. Nothing was removed.";
    for phase in [Phase::Start, Phase::Challenge, Phase::Decision] {
        for (status, wire, text, exit) in [
            (409, r#"{"error":"removal_changed"}"#, CHANGED, 1),
            (404, r#"{"error":"target_not_found"}"#, TARGET_GONE, 0),
            (409, r#"{"error":"removal_self"}"#, "The target is this computer. To remove its account key, run `ck account devices remove this-computer`. Nothing was removed.", 1),
            (401, r#"{"error":"machine_revoked"}"#, REVOKED, 1),
            (403, r#"{"error":"step_up_required"}"#, TOO_OLD, 1),
            (409, r#"{"error":"attestation_expired"}"#, TOO_OLD, 1),
            (409, r#"{"error":"challenge_expired"}"#, TOO_OLD, 1),
            (409, r#"{"error":"attestation_spent"}"#, USED, 1),
            (409, r#"{"error":"challenge_spent"}"#, USED, 1),
            (404, r#"{"error":"removal_not_found"}"#, UNSUPPORTED, 1),
            (405, "<html>not supported</html>", UNSUPPORTED, 1),
            (405, "", UNSUPPORTED, 1),
            (401, r#"{"error":"signature_invalid"}"#, "The signature was not accepted. Run the command again on a current device.", 1),
            (401, r#"{"error":"approver_removed"}"#, "This computer's approval authority changed, so the signature was not accepted. Sign in again on a current device.", 1),
            (429, r#"{"error":"rate_limited","retry_after_s":17}"#, "Too many attempts. Wait for the delay the server reports, then try again.", 1),
            (429, r#"{"error":"challenge_limit"}"#, "Too many attempts. Wait for the delay the server reports, then try again.", 1),
            (503, r#"{"error":"approval_unavailable","retry_after_s":17}"#, "The account service cannot confirm this action right now. Nothing changed; try again shortly.", 1),
            (503, r#"{"error":"account_check_unavailable"}"#, "The account service cannot confirm this action right now. Nothing changed; try again shortly.", 1),
            (403, r#"{"error":"account_deleted"}"#, DELETED_MESSAGE, 5),
            (409, r#"{"error":"account_deletion_pending"}"#, PENDING_MESSAGE, 6),
        ] {
            if phase == Phase::Start && text == REVOKED { continue; }
            let ceremony = Ceremony::new("email", HandoffMode::Paste);
            let run = run_refusal(refusal_steps(&ceremony, phase, status, wire), phase);
            assert_eq!(run.status.code(), Some(exit));
            run.text(text);
            run.omits(UNCERTAIN);
            if wire.contains("rate_limited") { run.text("17 seconds"); }
            assert_eq!(run.requests.iter().filter(|r| r.path == "/v1/machine/keys").count(), 1);
        }
    }
}

#[test]
fn malformed_and_crossed_refusals_do_not_borrow_a_row() {
    for phase in [Phase::Start, Phase::Challenge, Phase::Decision] {
        for (status, wire) in [
            (500, r#"{"error":"target_not_found"}"#),
            (503, r#"{"error":"removal_changed"}"#),
            (500, r#"{"error":"machine_revoked"}"#),
            (400, r#"{"error":"challenge_spent"}"#),
            (404, r#"["target_not_found"]"#),
            (
                404,
                r#"{"error":"target_not_found","\u0065rror":"target_not_found"}"#,
            ),
            (404, r#"{"error":"target_not_found","extra":null}"#),
        ] {
            let ceremony = Ceremony::new("email", HandoffMode::Paste);
            let run = run_refusal(refusal_steps(&ceremony, phase, status, wire), phase);
            run.success(false);
            run.omits(CHANGED);
            run.omits(TARGET_GONE);
            run.omits(REVOKED);
            run.omits("The confirmation was already used.");
            if phase == Phase::Decision && status >= 500 {
                run.text(UNCERTAIN);
            } else {
                run.text("Nothing was removed.");
                run.omits(UNCERTAIN);
            }
        }
    }
}

#[test]
fn only_the_two_start_refusals_read_a_fresh_list_and_only_a_readable_list_proves_gone() {
    use cortexkit_account_cli::deletion::DELETED_MESSAGE;
    for code in ["machine_revoked", "machine_not_found"] {
        for (kind, exit) in [("gone", 0), ("live", 1), ("unreadable", 1), ("terminal", 5)] {
            let ceremony = Ceremony::new("email", HandoffMode::Paste);
            let mut steps = refusal_steps(
                &ceremony,
                Phase::Start,
                401,
                &json!({"error": code}).to_string(),
            );
            let read = keys_step(if kind == "live" {
                list_keys(TARGET)
            } else {
                json!([])
            });
            steps.push(match kind {
                "unreadable" => read.refusal(503, "account_check_unavailable"),
                "terminal" => read.refusal(403, "account_deleted"),
                _ => read,
            });
            let run = run_refusal(steps, Phase::Start);
            assert_eq!(run.status.code(), Some(exit));
            assert_eq!(
                run.requests
                    .iter()
                    .filter(|r| r.path == "/v1/machine/keys")
                    .count(),
                2
            );
            match kind {
                "gone" => {
                    run.text("Build server was already removed from your account.");
                    run.text(ANOTHER_ENTRY);
                }
                "terminal" => run.text(DELETED_MESSAGE),
                _ if code == "machine_revoked" => run.text(REVOKED),
                _ => run.text("Nothing was removed."),
            }
        }
    }
}
