use super::*;
use cortexkit_account_cli::{
    approval::Principal,
    client::{
        AccountFeatures, ClientError, RemovalEntry, RemovalScope, ReplyHeader, ReplyMetadata,
    },
    device_transcript::{removal_transcript, RemovalChallenge},
    status::{read_account_with_metadata, AccountRead},
};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const HEADERS_ROUTE: &str = "/v1/machine/removal-test";

#[tokio::test]
async fn removal_metadata_uses_only_success_headers_and_preserves_wire_order() {
    use ReplyHeader::{Absent, Present};
    let linked = "a".repeat(64);
    let headers = |status| {
        Step::new("POST", HEADERS_ROUTE, json!({"error":"rate_limited"}))
            .status(status)
            .header("CK-Account-FEATURES", "future-2, removals-other-extra")
            .header("ck-account-features", "unrelated,\tremovals-other")
            .header("CK-Removal-Entries", format!("machine:{OTHER_KEY_ID}"))
            .header(
                "ck-removal-entries",
                format!("rendezvous:{linked},\t machine:{ENROLLMENT_ID}"),
            )
            .header("ck-removal-scope", "account")
            .header("CK-LAST-APPROVER", "true")
            .header("Retry-After", "7")
    };
    let server = StandIn::new(vec![
        headers(200),
        headers(429),
        Step::new("POST", HEADERS_ROUTE, json!({})),
    ]);
    let client = server.client();
    let read = || client.machine_raw_with_metadata(Method::POST, HEADERS_ROUTE, None, None, None);
    let success = read().await.unwrap();
    let expected = vec![
        RemovalEntry::Machine(OTHER_KEY_ID.into()),
        RemovalEntry::Rendezvous(linked.clone()),
        RemovalEntry::Machine(ENROLLMENT_ID.into()),
    ];
    assert_eq!(
        success.metadata,
        ReplyMetadata {
            features: Present(AccountFeatures {
                removals_other: true
            }),
            removal_scope: Present(RemovalScope::Account),
            removal_entries: Present(expected.clone()),
            last_approver: Present(()),
        }
    );
    assert_eq!(
        success
            .metadata
            .entries_for_other(RemovalScope::Account, OTHER_KEY_ID, KEY_ID),
        Present(expected.as_slice())
    );
    let refusal = read().await.unwrap();
    assert_eq!(refusal.metadata, ReplyMetadata::default());
    assert_eq!(
        refusal.reply.refusal(),
        Some((
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited".into(),
            Some(7)
        ))
    );
    let absent = read().await.unwrap();
    assert_eq!(absent.metadata, ReplyMetadata::default());
    assert_eq!(
        absent
            .metadata
            .entries_for_other(RemovalScope::Account, OTHER_KEY_ID, KEY_ID),
        Absent
    );
    server.finish();
}

#[tokio::test]
async fn malformed_removal_headers_are_not_absent_or_partly_accepted() {
    use ReplyHeader::{Malformed, Present};
    let server = StandIn::new(vec![
        Step::new("POST", HEADERS_ROUTE, json!({}))
            .header("ck-account-features", "removals-other")
            .header("CK-ACCOUNT-FEATURES", "unknown, Invalid")
            .header("ck-removal-scope", "account")
            .header("CK-Removal-Scope", "account")
            .header("ck-last-approver", "true")
            .header("Ck-Last-Approver", "true"),
        Step::new("POST", HEADERS_ROUTE, json!({}))
            .header("ck-account-features", "removals-other-extra")
            .header("ck-removal-scope", "Account")
            .header("ck-last-approver", "false"),
        Step::new("POST", HEADERS_ROUTE, json!({}))
            .header("ck-account-features", "removals-other,")
            .header("ck-last-approver", "true, true"),
    ]);
    let client = server.client();
    let read = || client.machine_raw_with_metadata(Method::POST, HEADERS_ROUTE, None, None, None);
    let reply = read().await.unwrap();
    assert_eq!(reply.metadata.features, Malformed);
    assert_eq!(reply.metadata.removal_scope, Malformed);
    assert_eq!(reply.metadata.last_approver, Malformed);
    let reply = read().await.unwrap();
    assert_eq!(
        reply.metadata.features,
        Present(AccountFeatures {
            removals_other: false
        })
    );
    assert_eq!(reply.metadata.removal_scope, Malformed);
    assert_eq!(reply.metadata.last_approver, Malformed);
    let reply = read().await.unwrap();
    assert_eq!(reply.metadata.features, Malformed);
    assert_eq!(reply.metadata.last_approver, Malformed);
    server.finish();
}

#[tokio::test]
async fn removal_entries_must_be_distinct_valid_and_bound_to_target_scope_and_actor() {
    use ReplyHeader::{Malformed, Present};
    let target = format!("machine:{OTHER_KEY_ID}");
    let own = format!("machine:{KEY_ID}");
    let linked = format!("rendezvous:{}", "a".repeat(64));
    let extra = format!("machine:{ENROLLMENT_ID}");
    let bad_lists = [
        format!("{target},{target}"),
        format!("{target},"),
        format!("{target},, {extra}"),
        format!("{target},unknown:{OTHER_KEY_ID}"),
        format!("{target},machine:0"),
        format!("{target},rendezvous:{}", "A".repeat(64)),
        format!("{target},rendezvous:"),
    ];
    let list_step = |value: &str| {
        Step::new("POST", HEADERS_ROUTE, json!({})).header("ck-removal-entries", value)
    };
    let mut steps: Vec<_> = bad_lists.iter().map(|list| list_step(list)).collect();
    steps.extend([
        list_step(&target),
        list_step(&format!("{target},{linked}")),
        list_step(&format!("{target},{extra},{linked}")),
        list_step(&format!("{target},{extra}")),
        list_step(&format!("{extra},{target}")),
        list_step(&format!("{target},{own}")),
    ]);
    let server = StandIn::new(steps);
    let client = server.client();
    let read = || client.machine_raw_with_metadata(Method::POST, HEADERS_ROUTE, None, None, None);
    for _ in bad_lists {
        assert_eq!(read().await.unwrap().metadata.removal_entries, Malformed);
    }
    for (account_valid, entry_valid) in [
        (true, true),
        (true, false),
        (true, false),
        (true, false),
        (false, false),
        (false, false),
    ] {
        let metadata = read().await.unwrap().metadata;
        for (scope, valid) in [
            (RemovalScope::Account, account_valid),
            (RemovalScope::Entry, entry_valid),
        ] {
            let bound = metadata.entries_for_other(scope, OTHER_KEY_ID, KEY_ID);
            if valid {
                assert!(
                    matches!(bound, Present(entries) if entries.first() == Some(&RemovalEntry::Machine(OTHER_KEY_ID.into())))
                );
            } else {
                assert_eq!(bound, Malformed);
            }
        }
    }
    server.finish();
}

#[tokio::test]
async fn discovery_keeps_the_account_reply_and_only_accepts_the_exact_old_service_refusal() {
    let account = format!(
        r#"{{"account_id":"{ACCOUNT}","created_at_ms":1,"methods":[{{"kind":"email","label":"Email"}}]}}"#
    );
    let not_found = "{ \"error\":\n \"not_found\" }";
    let array_account = format!(r#"["{ACCOUNT}",1,[]]"#);
    let array_method =
        format!(r#"{{"account_id":"{ACCOUNT}","created_at_ms":1,"methods":[["email","Email"]]}}"#);
    let no_methods = format!(r#"{{"account_id":"{ACCOUNT}","created_at_ms":1}}"#);
    let scenarios = [
        (200, account.as_str()),
        (404, not_found),
        (200, array_account.as_str()),
        (200, array_method.as_str()),
        (200, no_methods.as_str()),
        (404, r#"{"error":"not_found","extra":0}"#),
        (404, r#"{"error":"not_found","error":"not_found"}"#),
        (404, r#"{"\u0065rror":"not_found"}"#),
        (404, r#"["not_found"]"#),
        (404, r#"{"error":"removal_not_found"}"#),
        (401, not_found),
        (405, not_found),
        (503, not_found),
        (201, account.as_str()),
        (429, r#"{"error":"rate_limited"}"#),
        (403, r#"{"error":"account_deleted"}"#),
        (409, r#"{"error":"account_deletion_pending"}"#),
    ];
    let steps = scenarios
        .iter()
        .map(|(status, bytes)| {
            Step::new("GET", "/v1/machine/account", Value::Null)
                .status(*status)
                .raw_reply(*bytes)
                .header("CK-Account-Features", "removals-other")
                .header("Retry-After", "7")
                .expect(|request| assert!(request.bearer() == Some(WORKER_JWT)))
        })
        .collect();
    let server = StandIn::new(steps);
    let client = server.client();
    let Ok(AccountRead::Available {
        account: read,
        response,
    }) = read_account_with_metadata(&client, WORKER_JWT).await
    else {
        panic!("expected a documented account reply");
    };
    assert_eq!(read.account_id, ACCOUNT);
    assert_eq!(read.methods.len(), 1);
    assert!(response.reply.body.as_slice() == account.as_bytes());
    assert_eq!(
        response.metadata.features,
        ReplyHeader::Present(AccountFeatures {
            removals_other: true
        })
    );
    let Ok(AccountRead::NotSupported { response }) =
        read_account_with_metadata(&client, WORKER_JWT).await
    else {
        panic!("expected the documented old-service refusal");
    };
    assert_eq!(response.reply.status, StatusCode::NOT_FOUND);
    assert!(response.reply.body.as_slice() == not_found.as_bytes());
    assert_eq!(response.metadata.features, ReplyHeader::Absent);
    for (status, _) in scenarios.into_iter().skip(2) {
        let Err(error) = read_account_with_metadata(&client, WORKER_JWT).await else {
            panic!("unexpected discovery success for case with status {status}");
        };
        match status {
            200 => assert!(matches!(error, ClientError::MalformedResponse(_))),
            403 | 409 => assert!(matches!(error, ClientError::Terminal(_))),
            429 => assert_eq!(
                cortexkit_account_cli::client::Pause::from_error(&error)
                    .unwrap()
                    .0,
                7
            ),
            _ => assert!(
                matches!(error, ClientError::Api { status: actual, .. } if actual == status)
            ),
        }
    }
    server.finish();
}

#[derive(Deserialize)]
struct RecordedReply {
    step: u8,
    route: String,
    status: u16,
    headers: std::collections::BTreeMap<String, String>,
    reply_bytes: String,
}

impl RecordedReply {
    fn path(&self) -> &str {
        self.route.strip_prefix("POST ").unwrap()
    }

    fn stand_in(&self) -> Step {
        let step = Step::new("POST", self.path(), Value::Null)
            .status(self.status)
            .raw_reply(&self.reply_bytes);
        self.headers
            .iter()
            .fold(step, |step, (name, value)| step.header(name, value))
    }
}

#[tokio::test]
async fn recorded_machine_removal_challenges_rebuild_the_recorded_transcript() {
    let bytes = include_bytes!("../fixtures/removals-other-v1/replies.json");
    assert_eq!(
        hex(&Sha256::digest(bytes)),
        "835f5bfd934b4463ceccdc3244ad1c9704b753e69bcc8b2d2f8042dffefb8576"
    );
    let replies: Vec<RecordedReply> = serde_json::from_slice(bytes).unwrap();
    assert_eq!(replies.len(), 44);
    let challenges: Vec<_> = replies
        .iter()
        .filter(|case| {
            case.path().ends_with("/challenge")
                && case.path().contains("/removals/")
                && case.status == 200
        })
        .collect();
    assert_eq!(
        challenges.iter().map(|case| case.step).collect::<Vec<_>>(),
        [13, 30, 45, 55, 56, 63, 74]
    );
    let server = StandIn::new(challenges.iter().map(|case| case.stand_in()).collect());
    let client = server.client();
    for case in challenges {
        let challenge = if case.step == 74 {
            let recorded: RemovalChallenge = serde_json::from_str(&case.reply_bytes).unwrap();
            let principal = Principal {
                machine: Machine {
                    key_id: Some(recorded.target_device_id),
                    public_key_hex: recorded.ed25519_pubkey_hex,
                    account: recorded.account,
                    ..machine_state()
                },
                jwt: zeroize::Zeroizing::new(WORKER_JWT.into()),
            };
            let (challenge, last_approver) =
                principal.self_removal_challenge(&client).await.unwrap();
            assert!(last_approver);
            challenge
        } else {
            let reply = client
                .machine_raw_with_metadata(Method::POST, case.path(), None, Some(WORKER_JWT), None)
                .await
                .unwrap();
            assert!(reply.reply.body.as_slice() == case.reply_bytes.as_bytes());
            let challenge: RemovalChallenge = serde_json::from_slice(&reply.reply.body).unwrap();
            let ReplyHeader::Present(scope) = reply.metadata.removal_scope else {
                panic!("missing scope for step {}", case.step);
            };
            assert!(matches!(
                reply.metadata.entries_for_other(
                    scope,
                    &challenge.target_device_id,
                    &challenge.actor_device_id
                ),
                ReplyHeader::Present(_)
            ));
            challenge
        };
        assert_eq!(challenge.actor_roster, "machine");
        let rebuilt = removal_transcript(&challenge, &challenge.actor_device_id).unwrap();
        assert!(
            rebuilt == challenge.transcript.as_bytes(),
            "transcript mismatch for step {}",
            case.step
        );
    }
    server.finish();
}

const SELF_WARNING: &str = "Once this computer has left your account, none of your devices can approve a new one. A new device then waits 48 hours after all warnings arrive, or up to 7 days.";
const SELF_QUESTION: &str = "Remove this computer's account key now? [y/N]: ";
const REMOVE_SIGNATURE_DOMAIN: &str = "cortexkit-machine-removal-authorize|";

fn synthetic_self_steps(challenge: &Value, last_approver: Option<&str>) -> Vec<Step> {
    let mut steps = token_steps();
    steps.push(keys_step(json!([
        live_key(KEY_ID, "Local computer", None),
        live_key(OTHER_KEY_ID, "Work laptop", None),
    ])));
    let mut step = Step::new(
        "POST",
        "/v1/machine/removals/self/challenge",
        challenge.clone(),
    );
    if let Some(value) = last_approver {
        step = step.header("ck-last-approver", value);
    }
    steps.push(step);
    steps
}

#[test]
fn last_approver_self_removal_requires_its_own_yes_even_after_a_name_confirmation() {
    for (target, terminal, input, confirmed) in [
        (KEY_ID, true, "yes\n", true),
        (KEY_ID, true, "no\n", false),
        (KEY_ID, true, "\n", false),
        (KEY_ID, true, "", false),
        ("this-computer", false, "yes\n", false),
        ("Local computer", true, "yes\n", false),
        ("Local computer", true, "yes\nyes\n", true),
    ] {
        let home = StateHome::with_machine();
        let challenge = self_challenge();
        let mut steps = synthetic_self_steps(&challenge, Some("true"));
        if target != KEY_ID {
            steps[2].path = LINKED_KEYS_ROUTE.into();
        }
        if confirmed {
            let transcript = challenge["transcript"]
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec();
            let challenge_id = challenge["challenge_id"].as_str().unwrap().to_owned();
            steps.push(
                Step::new(
                    "POST",
                    "/v1/machine/removals/self",
                    json!({"removal": reply_removal(&challenge, "removed")}),
                )
                .expect(move |request| {
                    assert!(request.body()["challenge_id"] == challenge_id);
                    verify(
                        transcript.clone(),
                        request.body()["signature"].as_str().unwrap(),
                        COMPUTER_PUBLIC,
                    );
                }),
            );
        }
        let server = StandIn::new(steps);
        let output = run_protected_removal(&server, &[target], input, terminal);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), confirmed);
        assert!(!stdout.contains("It is the last computer in your account."));
        if terminal {
            assert!(stdout.contains(&format!("{SELF_WARNING}\n{SELF_QUESTION}")));
            assert_eq!(stdout.matches(SELF_QUESTION).count(), 1);
            if target == "Local computer" {
                assert!(stdout.contains(&format!("Remove this computer from your account? [y/N]: Removing this computer from account {ACCOUNT}.")));
            }
        } else {
            assert!(!stdout.contains(SELF_WARNING));
            assert!(!stdout.contains(SELF_QUESTION));
            assert!(stderr.contains(&format!(
                "{SELF_WARNING}\nRun this command in a terminal to confirm."
            )));
        }
        if confirmed {
            assert!(stdout.contains("This computer's account key is removed."));
            assert!(!stdout.contains("Your other devices are still being told."));
            let signed = fs::read_to_string(home._dir.path().join("signed-payloads")).unwrap();
            assert_eq!(signed.matches(REMOVE_SIGNATURE_DOMAIN).count(), 1);
        } else {
            assert!(stderr.contains("Nothing was removed."));
            reply_nothing_signed(&home, REMOVE_SIGNATURE_DOMAIN, &server);
        }
        server.finish();
    }
}

#[test]
fn removing_the_last_computer_needs_one_yes_in_a_terminal() {
    const LAST: &str = "It is the last computer in your account.\n";
    for target in [KEY_ID, "this-computer"] {
        for (input, confirmed) in [("y\n", true), ("n\n", false), ("\n", false), ("", false)] {
            let home = StateHome::with_machine();
            let challenge = self_challenge();
            let mut steps = token_steps();
            let rows = json!([live_key(KEY_ID, "Local computer", None)]);
            steps.push(if target == KEY_ID {
                keys_step(rows)
            } else {
                linked_keys_step(rows)
            });
            steps.push(Step::new(
                "POST",
                "/v1/machine/removals/self/challenge",
                challenge.clone(),
            ));
            if confirmed {
                steps.push(Step::new(
                    "POST",
                    "/v1/machine/removals/self",
                    json!({"removal": reply_removal(&challenge, "removed")}),
                ));
            }
            let server = StandIn::new(steps);
            let output = run_protected_removal(&server, &[target], input, true);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert_eq!(output.status.success(), confirmed, "{output:?}");
            assert_eq!(stdout.matches(SELF_QUESTION).count(), 1, "{stdout}");
            assert!(stdout.find(LAST) < stdout.find(SELF_QUESTION), "{stdout}");
            assert!(!stdout.contains(SELF_WARNING));
            if !confirmed {
                assert!(String::from_utf8_lossy(&output.stderr).contains("Nothing was removed."));
                reply_nothing_signed(&home, REMOVE_SIGNATURE_DOMAIN, &server);
            }
            server.finish();
        }
    }
}

#[test]
fn self_removal_stops_without_a_signature_on_bad_header_or_closed_stdout() {
    for (header, closed) in [(Some("false"), false), (None, true)] {
        let home = StateHome::with_machine();
        let server = StandIn::new(synthetic_self_steps(&self_challenge(), header));
        let stdout = if closed {
            platform::closed_stdout()
        } else {
            std::process::Stdio::piped()
        };
        let output = run_removal_with_stdout(&server, &[KEY_ID], "", true, stdout);
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("panicked"));
        assert!(stderr.contains(if closed {
            "The output could not be written"
        } else {
            "Nothing was removed."
        }));
        reply_nothing_signed(&home, REMOVE_SIGNATURE_DOMAIN, &server);
        server.finish();
    }
}

struct SelfQuestionTerminal {
    fail_at: Option<&'static str>,
    now_ms: u64,
    answered: Cell<bool>,
}

impl Terminal for SelfQuestionTerminal {
    fn prompt(&self, _: &str) -> Result<String, DevicesError> {
        self.answered.set(true);
        Ok("yes".to_owned())
    }

    fn now_ms(&self) -> u64 {
        self.now_ms
    }

    fn show_list(&self, text: &str, required: bool) -> std::io::Result<()> {
        assert!(required);
        if self.fail_at.is_some_and(|at| text.starts_with(at)) {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    async fn wait(&self, _: u64) {}

    fn interactive(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn self_removal_stops_on_required_output_failure() {
    for fail_at in [SELF_WARNING, SELF_QUESTION] {
        let home = StateHome::with_machine();
        let challenge = self_challenge();
        let terminal = SelfQuestionTerminal {
            fail_at: Some(fail_at),
            now_ms: 0,
            answered: Cell::new(false),
        };
        let server = StandIn::new(synthetic_self_steps(&challenge, Some("true")));
        let client = server.client();
        let error = devices(&server, &client)
            .remove(KEY_ID, None, &terminal)
            .await
            .unwrap_err();
        assert!(matches!(error, DevicesError::Output(_)));
        assert!(!terminal.answered.get());
        reply_nothing_signed(&home, REMOVE_SIGNATURE_DOMAIN, &server);
        server.finish();
    }
}

/// A computer whose clock runs ahead can still be removed, and the service's own "too late" counts.
#[tokio::test]
async fn only_the_service_decides_that_a_self_removal_came_too_late() {
    for refused in [false, true] {
        let home = StateHome::with_machine();
        let challenge = self_challenge();
        let deadline: u64 = challenge["expires_at_ms"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let terminal = SelfQuestionTerminal {
            fail_at: None,
            now_ms: deadline + 3_600_000,
            answered: Cell::new(false),
        };
        let mut steps = synthetic_self_steps(&challenge, Some("true"));
        let decision = Step::new(
            "POST",
            "/v1/machine/removals/self",
            json!({"removal": reply_removal(&challenge, "removed")}),
        );
        steps.push(if refused {
            decision.refusal(409, "challenge_expired")
        } else {
            decision
        });
        let server = StandIn::new(steps);
        let client = server.client();
        let result = devices(&server, &client)
            .remove(KEY_ID, None, &terminal)
            .await;
        assert!(terminal.answered.get());
        if refused {
            let step = cortexkit_account_cli::devices::describe(&result.unwrap_err()).unwrap();
            assert!(step.contains("Run the command again"), "{step}");
        } else {
            result.unwrap();
        }
        let signed = fs::read_to_string(home._dir.path().join("signed-payloads")).unwrap();
        assert_eq!(signed.matches(REMOVE_SIGNATURE_DOMAIN).count(), 1);
        server.finish();
    }
}
