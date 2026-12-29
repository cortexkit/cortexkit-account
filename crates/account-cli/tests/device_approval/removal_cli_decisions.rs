use super::*;

const BOTH_LINKED: Impact<'static> = Impact {
    further: &[("rendezvous", LINKED), ("rendezvous", SECOND_LINKED)],
    ..PAIRED
};

#[test]
fn lost_response_repeats_identical_bytes_once_and_keeps_terminal_errors_separate() {
    for (first_kind, repeat, status, unknown, succeeded) in [
        ("disconnect", "verified", 0, false, true),
        ("headers", "verified", 0, false, true),
        ("success body", "verified", 0, false, true),
        ("disconnect", "lost", 0, true, false),
        ("disconnect", "target_not_found", 404, true, false),
        ("disconnect", "account_deleted", 403, true, false),
        ("disconnect", "account_deletion_pending", 409, true, false),
        ("account_deleted", "", 403, false, false),
        ("account_deletion_pending", "", 409, false, false),
    ] {
        let ceremony = Ceremony::new("email", HandoffMode::Paste);
        let (mut steps, challenge) = decision_steps(&ceremony, TARGET, PAIRED, PAIRED);
        let first = decision_step(Value::Null, &challenge);
        steps.push(match first_kind {
            "disconnect" => first.disconnect(),
            "headers" => first
                .raw_http_reply("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Len"),
            "success body" => first.raw_http_reply(
                "HTTP/1.1 200 OK\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{",
            ),
            _ => first.refusal(status, first_kind),
        });
        if !repeat.is_empty() {
            let step = decision_step(PAIRED.decision("removed"), &challenge);
            steps.push(match repeat {
                "verified" => step,
                "lost" => step.disconnect(),
                _ => step.refusal(status, repeat),
            });
        }
        if succeeded {
            steps.extend(relay_look_steps("github", Some(&[KEY_ID])));
        }
        let run = run_cli(
            steps,
            &[TARGET, "--method", "email"],
            Input::Pipe,
            ceremony.handoff,
            &format!("{CODE}\n"),
        );
        run.success(succeeded);
        run.counts(1, [1, 1, 1, 1, if repeat.is_empty() { 1 } else { 2 }, 0, 0]);
        assert_eq!(run.signatures, 1);
        let posts: Vec<_> = run.requests.iter().filter(|r| r.path == DECIDE).collect();
        if posts.len() == 2 {
            assert!(
                posts[0].raw_body == posts[1].raw_body,
                "repeat did not send the same signed bytes"
            );
        }
        if unknown {
            run.text(UNCERTAIN);
            run.omits("Nothing was removed.");
        } else {
            run.omits(UNCERTAIN);
        }
        if status == 403 || status == 409 {
            use cortexkit_account_cli::deletion::{DELETED_MESSAGE, PENDING_MESSAGE};
            let (exit, message) = if status == 403 {
                (5, DELETED_MESSAGE)
            } else {
                (6, PENDING_MESSAGE)
            };
            assert_eq!(run.status.code(), Some(exit));
            assert!(
                run.stderr
                    .lines()
                    .any(|line| line == format!("ck account: {message}")),
                "terminal error needs its own top-level line"
            );
        }
        if succeeded {
            advice(&run, TARGET);
        } else {
            no_advice(&run);
        }
    }
}

#[test]
fn complete_unbound_oversized_and_cut_refusal_replies_never_repeat() {
    for changed in [
        "cut 409",
        "cut 503",
        "malformed",
        "oversized",
        "linked id",
        "order",
        "scope",
        "removal id",
        "generation",
        "pending",
        "escaped duplicate",
        "entry array",
        "extra member",
    ] {
        let ceremony = Ceremony::new("email", HandoffMode::Paste);
        let (mut steps, challenge) = decision_steps(&ceremony, TARGET, BOTH_LINKED, BOTH_LINKED);
        let mut reply = BOTH_LINKED.decision("removed");
        let step = decision_step(Value::Null, &challenge);
        steps.push(match changed {
            "cut 409" => step.raw_http_reply("HTTP/1.1 409 Conflict\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{"),
            "cut 503" => step.raw_http_reply("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{"),
            "malformed" => step.raw_reply("{"),
            "oversized" => step.raw_reply(" ".repeat(1024 * 1024 + 1)),
            "escaped duplicate" => step.raw_reply(format!(r#"{{"scop\u0065":"account",{}"#, &reply.to_string()[1..])),
            _ => {
                match changed {
                    "linked id" => reply["entries"][1]["device_id"] = json!("0".repeat(64)),
                    "order" => reply["entries"].as_array_mut().unwrap().swap(1, 2),
                    "scope" => reply["scope"] = json!("entry"),
                    "removal id" => reply["removal"]["removal_id"] = json!(MERGE_ID),
                    "generation" => reply["removal"]["target_approval_generation"] = json!("2"),
                    "pending" => reply["removal"]["state"] = json!("pending"),
                    "entry array" => reply["entries"][0] = json!(["machine", OTHER_KEY_ID]),
                    "extra member" => reply["removal"]["extra"] = Value::Null,
                    _ => unreachable!(),
                }
                step.raw_reply(reply.to_string())
            }
        });
        let run = run_cli(
            steps,
            &[TARGET, "--method", "email"],
            Input::Pipe,
            ceremony.handoff,
            &format!("{CODE}\n"),
        );
        run.success(false);
        run.counts(1, [1, 1, 1, 1, 1, 0, 0]);
        assert_eq!(run.signatures, 1);
        if changed == "cut 409" {
            run.omits(UNCERTAIN);
        } else {
            run.text(UNCERTAIN);
            run.omits("Nothing was removed.");
        }
        no_advice(&run);
    }
}
