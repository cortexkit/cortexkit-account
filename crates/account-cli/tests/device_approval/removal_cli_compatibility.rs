use super::*;

const OLD_HINT: &str = "Connected Devices keeps its own list. Remove the computer there too, with `ck callosum devices remove`. Until then it still gets shared logins and keys.";

fn legacy_steps(status: u16, reply: Value, scope: Option<&str>) -> Vec<Step> {
    let mut steps = token_steps();
    steps.extend([
        linked_keys_step(list_keys(TARGET)),
        account_methods_step(json!([method_row("passkey")])),
    ]);
    let mut old = protected_removal_steps(reply, status, "passkey");
    if let Some(scope) = scope {
        let delete = old.pop().unwrap().header("CK-Removal-Scope", scope);
        old.push(delete);
    }
    steps.extend(old);
    steps
}

#[test]
fn old_flow_one_delete_with_no_impact_on_the_start_and_all_scope_results() {
    for (state, status) in [
        ("revoked", 200),
        ("pending", 202),
        ("retiring", 200),
        ("removed", 200),
    ] {
        for scope in [Some("account"), Some("entry"), None, Some("both")] {
            let mut view = machine_removal(state);
            view["device_name"] = json!("fresh.human.jwt");
            let reply = match state {
                "revoked" => json!({"revoked":true, "relay_propagation":"pending"}),
                "pending" => json!({"status":"pending", "removal":view}),
                _ => json!({"status":"retiring", "removal":view}),
            };
            let mut steps = legacy_steps(status, reply, scope);
            if state != "pending" {
                steps.extend(relay_look_steps("github", Some(&[KEY_ID])));
            }
            let answers = format!("12345678\n{CODE}\n");
            let run = run_cli(steps, &[TARGET], Input::Pipe, HandoffMode::Paste, &answers);
            run.success(true);
            run.counts(1, [1, 1, 1, 0, 0, 1, 2]);
            assert_eq!(run.signatures, 0);
            if state == "pending" {
                run.text("The removal is pending. It has not happened yet.");
                if scope == Some("account") {
                    run.text("If it is carried out, Build server is removed from your account.");
                }
                no_advice(&run);
            } else {
                run.text("Build server is removed from your account.");
                if state == "revoked" {
                    run.text("Its connection for GitHub events ends in a moment.");
                }
                advice(&run);
            }
            if state == "retiring" {
                run.text(FINAL);
            } else {
                run.omits(FINAL);
            }
            if scope == Some("account") {
                run.omits(OLD_HINT);
            } else {
                run.text(OLD_HINT);
            }
        }
    }
}

#[test]
fn old_flow_unbound_or_invalid_success_never_prints_a_card_or_repeats() {
    for outer in ["pending", "retiring"] {
        for mismatch in ["account", "key", "roster", "kind", "rotated", "undecodable"] {
            let mut view = machine_removal(outer);
            match mismatch {
                "account" => view["account"] = json!(ENROLLMENT_ID),
                "key" => view["target_device_id"] = json!(KEY_ID),
                "roster" => view["target_roster"] = json!("rendezvous"),
                "kind" => view["kind"] = json!("rotate"),
                "rotated" => view["state"] = json!("rotated"),
                _ => {}
            }
            let reply = if mismatch == "undecodable" {
                json!({"status":outer})
            } else {
                json!({"status":outer,"removal":view})
            };
            let run = run_cli(
                legacy_steps(200, reply, Some("account")),
                &[TARGET],
                Input::Pipe,
                HandoffMode::Paste,
                &format!("12345678\n{CODE}\n"),
            );
            run.success(false);
            run.counts(1, [1, 1, 1, 0, 0, 1, 2]);
            run.text(UNCERTAIN);
            run.omits("The removal is pending.");
            run.omits("is removed from your account.");
            run.omits(REMOVAL_ID);
            no_advice(&run);
        }
    }
}

#[test]
fn old_service_allows_an_unlisted_exact_id_but_not_email() {
    let mut email = token_steps();
    email.extend([
        linked_keys_step(list_keys(TARGET)),
        account_methods_step(json!([method_row("email")])),
    ]);
    let run = run_cli(
        email,
        &[TARGET, "--method", "email"],
        Input::Pipe,
        HandoffMode::Paste,
        "",
    );
    run.success(false);
    run.counts(1, [0; 7]);
    run.text("An email code can't confirm this change.");

    let mut exact = legacy_steps(
        200,
        json!({"revoked":true, "relay_propagation":"pending"}),
        None,
    );
    *exact
        .iter_mut()
        .find(|step| step.path == LINKED_KEYS_ROUTE)
        .unwrap() = linked_keys_step(json!([]));
    exact.extend(relay_look_steps("github", Some(&[KEY_ID])));
    let run = run_cli(
        exact,
        &[OTHER_KEY_ID],
        Input::Pipe,
        HandoffMode::Paste,
        &format!("12345678\n{CODE}\n"),
    );
    run.success(true);
    run.counts(1, [1, 1, 1, 0, 0, 1, 2]);
    run.text("The other computer is removed from your account.");
    advice(&run);
}

#[test]
fn self_confirmation_uses_a_real_terminal_and_never_relies_on_discovery() {
    const WARNING: &str = "Once this computer has left your account, none of your devices can approve a new one. A new device then waits 48 hours after all warnings arrive, or up to 7 days.";
    const QUESTION: &str = "Remove this computer's account key now? [y/N]: ";
    let challenge = self_challenge();
    for (target, listed, warning, state, input, answers) in [
        (KEY_ID, false, true, "retiring", Input::Pty, "yes\n"),
        ("this-computer", true, true, "removed", Input::Pty, "yes\n"),
        (
            "Local computer",
            true,
            true,
            "removed",
            Input::Pty,
            "yes\nyes\n",
        ),
        (KEY_ID, true, false, "removed", Input::Pipe, ""),
    ] {
        let mut steps = token_steps();
        let list = if target == KEY_ID {
            keys_step(list_keys(TARGET))
        } else {
            linked_keys_step(list_keys(TARGET))
        };
        steps.push(if listed {
            list
        } else {
            list.refusal(503, "account_check_unavailable")
        });
        let step = Step::new(
            "POST",
            "/v1/machine/removals/self/challenge",
            challenge.clone(),
        );
        steps.push(if warning {
            step.header("CK-Last-Approver", "true")
        } else {
            step
        });
        let transcript = challenge["transcript"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec();
        steps.push(
            Step::new(
                "POST",
                "/v1/machine/removals/self",
                json!({"removal":reply_removal(&challenge, state)}),
            )
            .expect(move |req| {
                assert!(req.bearer() == Some(WORKER_JWT));
                verify(
                    transcript.clone(),
                    req.body()["signature"].as_str().unwrap(),
                    COMPUTER_PUBLIC,
                );
            }),
        );
        let run = run_cli(steps, &[target], input, HandoffMode::Paste, answers);
        run.success(true);
        run.counts(0, [0; 7]);
        assert_eq!(run.signatures, 1);
        if warning {
            run.text(&format!("{WARNING}\n{QUESTION}"));
        } else {
            run.omits(WARNING);
            run.omits(QUESTION);
        }
        run.text("This computer's account key is removed.");
        run.text(ONLY_THE_ACCOUNT_KEY);
        if state == "retiring" {
            run.text(FINAL);
        } else {
            run.omits(FINAL);
        }
        no_advice(&run);
    }
}

#[test]
fn help_describes_conditional_email_and_the_self_question() {
    let run = run_cli(vec![], &["--help"], Input::Pipe, HandoffMode::Paste, "");
    run.success(true);
    run.counts(0, [0; 7]);
    let help = run.stdout.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(help.contains("Use this sign-in method to confirm: github, google, apple or passkey. Email also works if the account service can remove a computer with one sign-in. Otherwise, choose from your account's methods."));
    assert!(help.contains("If none of your other devices can approve a new one, `this-computer` and its key ID ask first, too, and without a terminal they are refused."));
}
