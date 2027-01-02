use super::*;

#[test]
fn removal_discovery_requests_linked_machine_keys_once() {
    let mut steps = token_steps();
    steps.push(linked_keys_step(list_keys(TARGET)));
    let run = run_cli(
        steps,
        &["Unknown computer"],
        Input::Pipe,
        HandoffMode::Paste,
        "",
    );
    let key_reads: Vec<_> = run
        .requests
        .iter()
        .filter(|request| request.path == "/v1/machine/keys")
        .collect();
    assert_eq!(key_reads.len(), 1);
    assert_eq!(key_reads[0].query.as_deref(), Some("linked=1"));
    run.success(false);
    run.text("Computer not found.");
}

#[test]
fn ambiguous_connected_names_refuse_before_sign_in_and_show_both_candidates() {
    let another = "02".repeat(32);
    for (input, first_account, first_connected, second_connected) in [
        ("Beech", "Old host", "Beech", "Be\u{200b}ech"),
        ("Beech", "Beech", "Oak", "Beech"),
        ("this-computer", "Local computer", "Oak", "this-computer"),
    ] {
        let mut own = live_key(KEY_ID, first_account, None);
        own["created_at_ms"] = json!(NOW);
        let mut other = target_key(TARGET);
        other["created_at_ms"] = json!(NOW + 86_400_000);
        let mut steps = token_steps();
        steps.push(linked_keys_step(json!([
            linked_key(own, LINKED),
            linked_key(other, &another),
        ])));
        let run = run_cli_with_setup(
            steps,
            &[input],
            Input::Pipe,
            HandoffMode::Paste,
            "",
            Stdio::piped(),
            |home| {
                callosum_list_helper(
                    home,
                    json!({"reply":{"devices":[
                        {"public_key":LINKED,"name":first_connected},
                        {"public_key":another,"name":second_connected},
                    ]}}),
                );
            },
        );
        run.success(false);
        run.counts(0, [0; 7]);
        assert_eq!(run.signatures, 0);
        assert_eq!(run.requests.len(), 3);
        run.text("Nothing was removed.");
        run.text(&format!(
            "{first_connected} ({first_account}) ({KEY_ID}) — added {}",
            cortexkit_account_cli::notice::local_time(NOW)
        ));
        let second_clean = second_connected.replace('\u{200b}', "");
        run.text(&format!(
            "{second_clean} ({TARGET}) ({OTHER_KEY_ID}) — added {}",
            cortexkit_account_cli::notice::local_time(NOW + 86_400_000)
        ));
    }
}

/// "name (other name)", copied from the list, where one of the two isn't shown in full.
#[test]
fn a_listed_pair_of_names_removes_nothing_if_one_of_them_is_cut_off() {
    let long = "x".repeat(65);
    let cut = &long[..64];
    for (account, connected, input) in [
        (TARGET, long.as_str(), format!("{cut} ({TARGET})")),
        (long.as_str(), "Beech", format!("Beech ({cut})")),
    ] {
        let mut steps = token_steps();
        steps.push(linked_keys_step(json!([
            live_key(KEY_ID, "Other host", None),
            linked_key(target_key(account), LINKED),
        ])));
        let run = run_cli_with_setup(
            steps,
            &[&input],
            Input::Pipe,
            HandoffMode::Paste,
            "",
            Stdio::piped(),
            |home| {
                callosum_list_helper(
                    home,
                    json!({"reply":{"devices":[{"public_key":LINKED,"name":connected}]}}),
                );
            },
        );
        run.success(false);
        run.counts(0, [0; 7]);
        run.text("The list doesn't show the full name. Nothing was removed.");
    }
}

#[test]
fn removal_by_either_name_or_key_keeps_the_exact_signed_wire_contract() {
    let both = format!("Beech ({TARGET})");
    for target in ["Beech", TARGET, both.as_str(), OTHER_KEY_ID] {
        let ceremony = Ceremony::new("email", HandoffMode::Paste);
        let mut steps = happy_steps(&ceremony, TARGET, PAIRED, PAIRED, "removed");
        steps[2] = linked_keys_step(json!([
            live_key(KEY_ID, "Other host", None),
            linked_key(target_key(TARGET), LINKED),
        ]));
        let run = run_cli_with_setup(
            steps,
            &[target, "--method", "email"],
            Input::Pipe,
            ceremony.handoff,
            &format!("{CODE}\n"),
            Stdio::piped(),
            |home| {
                callosum_list_helper(
                    home,
                    json!({"reply":{"devices":[
                        {"public_key":"03".repeat(32),"name":TARGET},
                        {"public_key":LINKED,"name":"Be\u{1b}ech"},
                    ]}}),
                );
            },
        );
        run.success(true);
        run.counts(1, [1, 1, 1, 1, 1, 0, 0]);
        assert_eq!(run.signatures, 1);
        assert!(run
            .stdout
            .starts_with(&format!("Removing Beech ({TARGET}) ({OTHER_KEY_ID}).\n")));
        run.text(&format!(
            "This removes Beech ({TARGET}) from your account and from Connected Devices."
        ));
        run.text(&format!(
            "Beech ({TARGET}) is removed from your account and from Connected Devices."
        ));
        run.omits("\x1b");
        let request = |path| run.requests.iter().find(|r| r.path == path).unwrap();
        let start = request(START);
        let public = start.body()["ed25519_pubkey_hex"].as_str().unwrap();
        assert_eq!(
            start.raw_body,
            format!(
                r#"{{"ed25519_pubkey_hex":"{public}","handoff_mode":"paste","method":"email","mutation_body":{{}},"operation":"machine_revoke_other","target":{{"account":"{ACCOUNT}","key_id":"{OTHER_KEY_ID}"}}}}"#
            )
        );
        assert_eq!(
            request(CHALLENGE).raw_body,
            format!(r#"{{"target_key_id":"{OTHER_KEY_ID}"}}"#)
        );
        let decision = request(DECIDE);
        let signature = decision.body()["signature"].as_str().unwrap();
        let target_fingerprint = fingerprint(&public_key([9; 32]));
        let transcript = format!("cortexkit-machine-removal-authorize|v1|account.cortexkit.io|{ACCOUNT}|3|{REMOVAL_ID}|1|revoke|machine|{OTHER_KEY_ID}|1|{target_fingerprint}|machine|{KEY_ID}|9|-|{CHALLENGE_ID}|{NONCE}|1");
        verify(transcript.into_bytes(), signature, COMPUTER_PUBLIC);
        assert_eq!(
            decision.raw_body,
            format!(r#"{{"challenge_id":"{CHALLENGE_ID}","signature":"{signature}"}}"#)
        );
    }
}

#[test]
fn one_step_offers_only_linked_methods_with_email_last() {
    let ceremony = Ceremony::new("email", HandoffMode::Paste);
    let mut steps = discovery(TARGET);
    steps.push(PAIRED.headers(ceremony.start()));
    let run = run_cli(steps, &[TARGET], Input::Pty, ceremony.handoff, "2\n\n");
    run.success(false);
    run.counts(1, [1, 0, 0, 0, 0, 0, 0]);
    run.text("Sign in with:\n  1. GitHub\n  2. Email\n");
    run.text("Sign-in stopped. No completion code was sent.");

    let mut steps = token_steps();
    steps.extend([
        linked_keys_step(list_keys(TARGET)),
        account_methods_step(json!([method_row("unknown")]))
            .header("CK-Account-Features", "removals-other"),
    ]);
    let run = run_cli(steps, &[TARGET], Input::Pipe, ceremony.handoff, "");
    run.success(false);
    run.counts(1, [0; 7]);
    run.text("Your account has no sign-in method that can confirm this change.");
    assert_eq!(run.signatures, 0);
}

#[test]
fn discovery_reads_once_and_only_selects_a_flow_from_a_documented_reply() {
    let account = json!({"account_id": ACCOUNT, "created_at_ms": 1_800_000_000_000u64, "methods": [method_row("passkey")]});
    for (target, method) in [
        (TARGET, None),
        (TARGET, Some("passkey")),
        (OTHER_KEY_ID, None),
        (OTHER_KEY_ID, Some("passkey")),
    ] {
        let mut args = vec![target];
        if let Some(method) = method {
            args.extend(["--method", method]);
        }
        for (status, body, features, flow) in [
            (200, account.to_string(), Some("removals-other"), "signed"),
            (200, account.to_string(), None, "old"),
            (200, account.to_string(), Some("future-feature"), "old"),
            (404, r#"{"error":"not_found"}"#.to_owned(), None, "old"),
            (200, account.to_string(), Some("removals-other, Invalid"), "stop"),
            (200, json!({"account_id": ENROLLMENT_ID, "created_at_ms": 0, "methods": []}).to_string(), Some("removals-other"), "stop"),
            (200, json!([ACCOUNT, 0, []]).to_string(), Some("removals-other"), "stop"),
            (200, json!({"account_id": ACCOUNT, "created_at_ms": 0, "methods": [["passkey", "Synthetic"]]}).to_string(), None, "stop"),
            (201, account.to_string(), Some("removals-other"), "stop"),
            (201, account.to_string(), None, "stop"),
            (401, r#"{"error":"machine_revoked"}"#.to_owned(), None, "stop"),
            (403, r#"{"error":"forbidden"}"#.to_owned(), None, "stop"),
            (429, r#"{"error":"rate_limited","retry_after_s":17}"#.to_owned(), None, "stop"),
            (503, r#"{"error":"account_check_unavailable"}"#.to_owned(), None, "stop"),
            (405, r#"{"error":"not_found"}"#.to_owned(), None, "stop"),
            (404, r#"{"error":"not_found","extra":true}"#.to_owned(), None, "stop"),
            (404, r#"{"error":"not_found","error":"not_found"}"#.to_owned(), None, "stop"),
            (404, r#"{"\u0065rror":"not_found"}"#.to_owned(), None, "stop"),
            (404, r#"["not_found"]"#.to_owned(), None, "stop"),
            (404, r#"{"error":"removal_not_found"}"#.to_owned(), None, "stop"),
        ] {
            let mut steps = token_steps();
            steps.push(linked_keys_step(list_keys(TARGET)));
            let read = Step::new("GET", ACCOUNT_ROUTE, Value::Null).status(status).raw_reply(body)
                .expect(|req| assert!(req.bearer() == Some(WORKER_JWT)));
            let read = if status == 429 { read.header("Retry-After", "17") } else { read };
            steps.push(if let Some(features) = features { read.header("ck-account-features", features) } else { read });
            let mut input = "";
            let mut counts = [0; 7];
            match flow {
                "signed" => {
                    counts[0] = 1;
                    steps.push(Step::new("POST", START, Value::Null).refusal(409, "removal_changed")
                        .expect(|req| assert!(req.bearer() == Some(WORKER_JWT) && req.body()["method"] == "passkey")));
                }
                "old" => {
                    let method = if method.is_some() || status == 200 { "passkey" } else { "github" };
                    counts[0] = 1;
                    counts[6] = 2;
                    input = if method == "passkey" { "12345678\n" } else { "" };
                    steps.extend(protected_removal_steps(Value::Null, 200, method).into_iter().take(2));
                    steps.push(Step::new("POST", START, Value::Null).refusal(409, "removal_changed")
                        .expect(move |req| assert!(req.bearer() == Some("fresh.human.jwt") && req.body()["method"] == method)));
                }
                _ => {}
            }
            let run = run_cli(steps, &args, Input::Pipe, HandoffMode::Paste, input);
            run.success(false);
            run.counts(1, counts);
            run.text("Nothing was removed.");
            if status == 429 {
                run.text("17 seconds");
            }
            assert_eq!(run.signatures, 0);
            no_advice(&run);
        }
        for disconnect in [true, false] {
            let mut steps = token_steps();
            if disconnect {
                steps.extend([
                    linked_keys_step(list_keys(TARGET)),
                    Step::new("GET", ACCOUNT_ROUTE, Value::Null).disconnect(),
                ]);
            } else {
                steps[1] = Step::new("POST", "/v1/machine/token", Value::Null)
                    .refusal(401, "machine_revoked");
            }
            let run = run_cli(steps, &args, Input::Pipe, HandoffMode::Paste, "");
            run.success(false);
            run.counts(usize::from(disconnect), [0; 7]);
            run.text("Nothing was removed.");
        }
    }
}

#[test]
fn selected_row_is_unique_live_well_formed_and_independent_of_the_challenge() {
    let live = target_key(TARGET);
    let mut revoked = live.clone();
    revoked["revoked_at_ms"] = json!(1);
    let mut no_revocation = live.clone();
    no_revocation
        .as_object_mut()
        .unwrap()
        .remove("revoked_at_ms");
    let mut bad_fingerprint = live.clone();
    bad_fingerprint["fingerprint"] = json!(machine::fingerprint(COMPUTER_PUBLIC).unwrap());
    let mut different_key = live.clone();
    different_key["key_id"] = json!(EXTRA_KEY);
    let duplicate =
        "The list of your computers has more than one entry for this key ID. Nothing was removed.";
    for (target, rows, read, success, text) in [
        (TARGET, json!([live, live]), false, false, duplicate),
        (OTHER_KEY_ID, json!([live, live]), false, false, duplicate),
        (TARGET, json!([live, revoked]), false, false, duplicate),
        (
            OTHER_KEY_ID,
            json!([revoked, live]),
            false,
            false,
            duplicate,
        ),
        (
            TARGET,
            json!([live, different_key, different_key]),
            false,
            false,
            "More than one computer has that name.",
        ),
        (
            OTHER_KEY_ID,
            json!([revoked]),
            false,
            true,
            "Build server was already removed from your account.",
        ),
        (OTHER_KEY_ID, json!([]), true, false, "Nothing was removed."),
        (
            OTHER_KEY_ID,
            Value::Null,
            true,
            false,
            "The computer was not looked up",
        ),
        (
            TARGET,
            Value::Null,
            false,
            false,
            "The computer was not looked up",
        ),
        (
            TARGET,
            json!([no_revocation]),
            true,
            false,
            "The account service returned an invalid entry",
        ),
        (
            OTHER_KEY_ID,
            json!([bad_fingerprint]),
            true,
            false,
            "The account service returned an invalid entry",
        ),
    ] {
        let mut steps = token_steps();
        steps.push(if rows.is_null() {
            linked_keys_step(rows).refusal(503, "account_check_unavailable")
        } else {
            linked_keys_step(rows)
        });
        if read {
            steps.push(advertised());
        }
        let run = run_cli(
            steps,
            &[target, "--method", "email"],
            Input::Pipe,
            HandoffMode::Paste,
            "",
        );
        run.success(success);
        run.counts(usize::from(read), [0; 7]);
        run.text(text);
        if success {
            run.text(ANOTHER_ENTRY);
        } else {
            run.omits("was already removed");
        }
        if text.starts_with("More than one") {
            assert_eq!(run.stderr.matches(OTHER_KEY_ID).count(), 1);
            assert_eq!(run.stderr.matches(EXTRA_KEY).count(), 1);
        }
        assert_eq!(run.signatures, 0);
        no_advice(&run);
    }
}
