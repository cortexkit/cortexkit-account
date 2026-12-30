use super::*;
use cortexkit_account_cli::device_transcript::removal_transcript;

#[test]
fn completion_and_renewal_failures_do_not_reach_the_removal_challenge() {
    for stop in [
        "sealed account",
        "wrong attestation",
        "wrong audience",
        "wrong purpose",
        "wrong operation",
        "attestation for other key",
        "empty",
        "duplicate",
        "escaped duplicate",
        "ordinary token",
        "array",
        "exchange",
    ] {
        let ceremony = Ceremony::new("email", HandoffMode::Paste);
        let mut steps = discovery(TARGET);
        steps.push(PAIRED.headers(ceremony.start()));
        let mut claims = machine::jwt_claims(&ceremony.attestation).unwrap();
        match stop {
            "wrong attestation" => claims["account"] = json!(ENROLLMENT_ID),
            "wrong audience" => claims["aud"] = json!("cortexkit-account"),
            "wrong purpose" => claims["purpose"] = json!("ordinary"),
            "wrong operation" => claims["operation"] = json!("account_delete"),
            "attestation for other key" => claims["target"]["key_id"] = json!(EXTRA_KEY),
            _ => {}
        }
        let token = jwt(claims);
        let reply = match stop {
            "empty" => json!({"attestation":""}),
            "ordinary token" => json!({"attestation":token, "jwt":"fresh.human.jwt"}),
            "array" => json!([token]),
            _ => json!({"attestation":token}),
        };
        let account = if stop == "sealed account" {
            ENROLLMENT_ID
        } else {
            ACCOUNT
        };
        let [first, completion] = ceremony.completion(account, reply);
        steps.push(first);
        if stop != "sealed account" {
            steps.push(match stop {
                "duplicate" => completion.raw_reply(format!(
                    r#"{{"attestation":"{token}","attestation":"{token}"}}"#
                )),
                "escaped duplicate" => completion.raw_reply(format!(
                    r#"{{"attestation":"{token}","attestatio\u006e":"{token}"}}"#
                )),
                _ => completion,
            });
        }
        if stop == "exchange" {
            let [challenge, exchange] = reexchange();
            steps.extend([challenge, exchange.refusal(401, "machine_revoked")]);
        }
        let run = run_cli(
            steps,
            &[TARGET, "--method", "email"],
            Input::Pipe,
            ceremony.handoff,
            &format!("{CODE}\n"),
        );
        run.success(false);
        run.counts(1, [1, 1, usize::from(stop != "sealed account"), 0, 0, 0, 0]);
        run.text("Nothing was removed.");
        assert_eq!(run.signatures, 0);
        assert_eq!(
            run.requests
                .iter()
                .filter(|r| r.path == "/v1/machine/token")
                .count(),
            if stop == "exchange" { 2 } else { 1 }
        );
        run.omits_credential(&token);
    }
}

#[test]
fn wrong_removal_challenge_never_signs_even_if_its_transcript_is_self_consistent() {
    for wrong in [
        "authorizer",
        "target ID",
        "target public key",
        "version",
        "fingerprint",
        "transcript",
    ] {
        let ceremony = Ceremony::new("email", HandoffMode::Paste);
        let mut steps = ceremony.through_completion(TARGET, PAIRED);
        steps.extend(reexchange());
        let mut challenge = signed_challenge(EXPIRES);
        match wrong {
            "authorizer" => challenge.actor_device_id = EXTRA_KEY.to_owned(),
            "target ID" => challenge.target_device_id = EXTRA_KEY.to_owned(),
            "target public key" => {
                let wrong_key = public_key([10; 32]);
                challenge.target_approval_fingerprint = fingerprint(&wrong_key);
                challenge.ed25519_pubkey_hex = wrong_key;
            }
            "version" => challenge.removal_version = "2".to_owned(),
            "fingerprint" => challenge.target_approval_fingerprint = fingerprint(COMPUTER_PUBLIC),
            "transcript" => challenge.transcript.push(' '),
            _ => unreachable!(),
        }
        if matches!(wrong, "authorizer" | "target ID" | "target public key") {
            challenge.transcript = String::from_utf8(
                removal_transcript(&challenge, &challenge.actor_device_id).unwrap(),
            )
            .unwrap();
        }
        steps.push(PAIRED.headers(ceremony.challenge(serde_json::to_value(challenge).unwrap())));
        let run = run_cli(
            steps,
            &[TARGET, "--method", "email"],
            Input::Pipe,
            ceremony.handoff,
            &format!("{CODE}\n"),
        );
        run.success(false);
        run.counts(1, [1, 1, 1, 1, 0, 0, 0]);
        run.text("Nothing was removed.");
        assert_eq!(run.signatures, 0);
    }
}

#[test]
fn closed_stdout_stops_both_other_flows_before_start_or_login() {
    for account in [
        advertised(),
        account_methods_step(json!([method_row("passkey")])),
    ] {
        let mut steps = token_steps();
        steps.extend([linked_keys_step(list_keys(TARGET)), account]);
        let run = run_cli(
            steps,
            &[TARGET, "--method", "passkey"],
            Input::ClosedOutput,
            HandoffMode::Paste,
            "",
        );
        assert_eq!(run.status.code(), Some(1));
        run.counts(1, [0; 7]);
        run.text("The output could not be written");
        run.omits("panicked");
        run.omits("/v1/machine/enroll?");
        assert_eq!(run.signatures, 0);
    }
}
