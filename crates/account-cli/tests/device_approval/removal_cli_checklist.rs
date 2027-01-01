use super::*;
use std::time::{Duration, Instant};

const CHECK_ID: &str = "a123456789012345678901234567890b";
// First 16 bytes of SHA-256 over 32 bytes of 0x11, not over the printed public key.
const FINGERPRINT: &str = "02d449a31fbb267c8f352e9968a79e3e";
const CHECK: [&str; 5] = [
    "secret",
    "copies-check",
    "--fingerprint",
    FINGERPRINT,
    "--json",
];
const COPIES: [&str; 5] = ["secret", "copies", "--check", CHECK_ID, "--json"];
const MORE: &str = "More keys and passwords matched than are shown here.";

fn vault_replies() -> Value {
    json!({
        "copies-check": {"check_id": CHECK_ID, "expires_at_ms": 4_000_000_000_000u64},
        "copies": {"items": [
            {"domain":"credential", "name":"OpenAI", "kind":"apikey", "id":"apikey:openai:build", "provider":"openai"},
            {"domain":"secret", "name":"build\u{1b}-key\n", "kind":"future-kind", "future_member": [1]},
            {"domain":"credential", "name":"OpenAI", "kind":"apikey", "id":"apikey:openai:build"},
            {"domain":"credential", "name":"sudo", "kind":"password", "id":"sudo", "computer":"Studio"}
        ], "more":true, "future_member": {}},
    })
}

fn run_with_checklist(steps: Vec<Step>, input: Input, answer: &str, vault: Value) -> Run {
    run_cli_with_setup(
        steps,
        &[TARGET, "--method", "email"],
        input,
        HandoffMode::Paste,
        &format!("{CODE}\n{answer}"),
        Stdio::piped(),
        |home| fs::write(home.join("vault-checklist.json"), vault.to_string()).unwrap(),
    )
}

fn recorded_reply(number: u64) -> (u16, Value) {
    let rows: Vec<Value> =
        serde_json::from_str(include_str!("../fixtures/removals-other-v1/replies.json")).unwrap();
    let row = rows.iter().find(|row| row["step"] == number).unwrap();
    assert_eq!(row["route"], format!("POST {DECIDE}"));
    (
        u16::try_from(row["status"].as_u64().unwrap()).unwrap(),
        serde_json::from_str(row["reply_bytes"].as_str().unwrap()).unwrap(),
    )
}

#[test]
fn verified_removal_reads_names_with_raw_key_fingerprint_and_safe_forward_compatible_text() {
    let ceremony = Ceremony::new("email", HandoffMode::Paste);
    let (mut steps, challenge) = decision_steps(&ceremony, TARGET, PAIRED, PAIRED);
    let (status, mut reply) = recorded_reply(15);
    // Rebind the recorded decision to the keys and challenge of this sign-in.
    let bound = PAIRED.decision("retiring");
    for field in [
        "account",
        "removal_id",
        "target_device_id",
        "target_approval_fingerprint",
        "ed25519_pubkey_hex",
    ] {
        reply["removal"][field] = bound["removal"][field].clone();
    }
    for (recorded, bound) in reply["entries"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .zip(bound["entries"].as_array().unwrap())
    {
        recorded["device_id"] = bound["device_id"].clone();
    }
    let home = temp_state_home();
    let confirmed = home.path().join("confirmed-removal");
    let marker = confirmed.clone();
    let decision = decision_step(reply.clone(), &challenge)
        .status(status)
        .reply_with(move |_| {
            fs::write(&marker, "confirmed").unwrap();
            reply.clone()
        });
    steps.push(decision);
    steps.extend(relay_look_steps("github", Some(&[KEY_ID])));
    let mut vault = vault_replies();
    vault["confirmed"] = json!(confirmed);
    let run = run_with_checklist(steps, Input::Pipe, "", vault);

    assert_eq!(run.status.code(), Some(0));
    assert_eq!(run.checklist_calls, [CHECK, COPIES]);
    assert!(run.stdout.contains(&format!(
        "Build server is removed from your account and from Connected Devices.\n{FINAL}\n\n{CHECKLIST_HEADING}\n  OpenAI (apikey:openai:build)\n  build-key\n  sudo (on Studio)\n{MORE}\nThis list may be incomplete. Check other computers too.\nChange them where they come from. Removing the computer does not erase its copies.\n"
    )), "{}", run.stdout);
    run.omits("\u{1b}");
    run.omits(CHECKLIST_UNKNOWN);
    run.omits("Change the API keys and passwords that were on");
    run.omits_credential(CHECK_ID);
    run.text(BACKUP);
}

#[test]
fn cancelled_uncertain_refused_and_already_done_removals_never_read_names() {
    let warned = Impact {
        warning: true,
        ..PAIRED
    };
    for (outcome, exit, expected) in [
        ("cancelled", 1, "Nothing was removed."),
        ("uncertain", 1, UNCERTAIN),
        ("refused", 1, "Check `ck account devices list` first."),
        (
            "already done",
            0,
            "The account entry of Build server is already gone.",
        ),
    ] {
        let ceremony = Ceremony::new("email", HandoffMode::Paste);
        let (mut steps, challenge) = decision_steps(
            &ceremony,
            TARGET,
            PAIRED,
            if outcome == "cancelled" {
                warned
            } else {
                PAIRED
            },
        );
        let decision = decision_step(Value::Null, &challenge);
        match outcome {
            "cancelled" => {}
            "uncertain" => {
                steps.push(decision.disconnect());
                steps.push(decision_step(Value::Null, &challenge).disconnect());
            }
            "refused" => {
                let (status, reply) = recorded_reply(17);
                steps.push(decision.status(status).raw_reply(reply.to_string()));
            }
            "already done" => steps.push(decision.refusal(404, "target_not_found")),
            _ => unreachable!(),
        }
        let run = run_with_checklist(steps, Input::AssumeTerminal, "no\n", vault_replies());
        assert_eq!(run.status.code(), Some(exit), "{outcome}: {}", run.stderr);
        run.text(expected);
        run.omits("OpenAI");
        no_advice(&run);
        // The check runs beside the sign-in, and a cancelled removal doesn't wait for it.
        if outcome != "cancelled" || !run.checklist_calls.is_empty() {
            assert_eq!(run.checklist_calls, [CHECK], "{outcome}");
        }
    }
}

#[test]
fn invalid_check_ids_are_never_passed_back_to_the_vault() {
    for id in [
        "".into(),
        format!("{CHECK_ID}0"),
        CHECK_ID[..31].into(),
        CHECK_ID.to_ascii_uppercase(),
        format!("{}g", &CHECK_ID[..31]),
        format!("{}\n", &CHECK_ID[..31]),
    ] {
        let ceremony = Ceremony::new("email", HandoffMode::Paste);
        let mut vault = vault_replies();
        vault["copies-check"]["check_id"] = json!(id);
        let run = run_with_checklist(
            happy_steps(&ceremony, TARGET, PAIRED, PAIRED, "removed"),
            Input::Pipe,
            "",
            vault,
        );
        assert_eq!(run.status.code(), Some(0));
        assert_eq!(run.checklist_calls, [CHECK], "invalid ID {id:?}");
        advice(&run);
    }
}

#[test]
fn old_vault_usage_empty_and_unreadable_replies_do_not_change_success_status() {
    for (verb, response, calls) in [
        ("copies-check", json!("usage"), vec![CHECK]),
        (
            "copies-check",
            json!({"check_id":null,"reason":"not_paired"}),
            vec![CHECK],
        ),
        ("copies", json!("usage"), vec![CHECK, COPIES]),
        (
            "copies",
            json!({"items":[],"more":false}),
            vec![CHECK, COPIES],
        ),
        (
            "copies",
            json!({"items":"not a list","more":false}),
            vec![CHECK, COPIES],
        ),
    ] {
        let ceremony = Ceremony::new("email", HandoffMode::Paste);
        let mut vault = vault_replies();
        vault[verb] = response;
        let run = run_with_checklist(
            happy_steps(&ceremony, TARGET, PAIRED, PAIRED, "removed"),
            Input::Pipe,
            "",
            vault,
        );
        assert_eq!(run.status.code(), Some(0));
        assert_eq!(run.checklist_calls, calls);
        run.text("Build server is removed from your account and from Connected Devices.");
        run.omits("Usage:");
        run.omits("unknown command");
        run.omits(CHECKLIST_HEADING);
        advice(&run);
    }
}

#[test]
fn failed_vault_list_read_does_not_show_the_names_it_printed() {
    let ceremony = Ceremony::new("email", HandoffMode::Paste);
    let mut vault = vault_replies();
    vault["copies"] = json!({
        "items": [{"domain":"secret", "name":"sample-build-key", "kind":"password"}],
        "more": false,
    });
    vault["exit_status"] = json!({"copies": 1});
    let run = run_with_checklist(
        happy_steps(&ceremony, TARGET, PAIRED, PAIRED, "removed"),
        Input::Pipe,
        "",
        vault,
    );
    assert_eq!(run.status.code(), Some(0));
    assert_eq!(run.checklist_calls, [CHECK, COPIES]);
    run.text("Build server is removed from your account and from Connected Devices.");
    run.omits_credential("sample-build-key");
    advice(&run);
}

fn assert_helper_deadline(verb: &str, calls: &[[&str; 5]]) {
    let ceremony = Ceremony::new("email", HandoffMode::Paste);
    let mut vault = vault_replies();
    vault[verb] = json!("hang");
    let start = Instant::now();
    let run = run_with_checklist(
        happy_steps(&ceremony, TARGET, PAIRED, PAIRED, "removed"),
        Input::Pipe,
        "",
        vault,
    );
    let elapsed = start.elapsed();
    // Allow time for the account ceremony and process startup in addition to
    // the five-second vault deadline, but not the stand-in's twelve-second alarm.
    assert!(elapsed < Duration::from_secs(8), "{verb} took {elapsed:?}");
    assert_eq!(run.status.code(), Some(0));
    assert_eq!(run.checklist_calls, calls);
    run.counts(1, [1, 1, 1, 1, 1, 0, 0]);
    advice(&run);
}

#[test]
fn hanging_precheck_has_a_deadline_and_does_not_prevent_removal() {
    assert_helper_deadline("copies-check", &[CHECK]);
}

#[test]
fn hanging_list_read_has_a_deadline_and_does_not_change_success() {
    assert_helper_deadline("copies", &[CHECK, COPIES]);
}

#[test]
fn no_unique_start_pairing_or_a_changed_pairing_cannot_yield_names() {
    let both = Impact {
        further: &[("rendezvous", LINKED), ("rendezvous", SECOND_LINKED)],
        ..PAIRED
    };
    let replaced = Impact {
        further: &[("rendezvous", SECOND_LINKED)],
        ..PAIRED
    };
    for (before, after, calls) in [
        (ENTRY, ENTRY, vec![]),
        (both, both, vec![]),
        (ENTRY, PAIRED, vec![]),
        (PAIRED, replaced, vec![CHECK]),
    ] {
        let ceremony = Ceremony::new("email", HandoffMode::Paste);
        let run = run_with_checklist(
            happy_steps(&ceremony, TARGET, before, after, "removed"),
            Input::AssumeTerminal,
            "yes\n",
            vault_replies(),
        );
        assert_eq!(run.status.code(), Some(0));
        assert_eq!(run.checklist_calls, calls);
        run.omits(CHECKLIST_HEADING);
        advice(&run);
    }
}
