fn save_add_repositories_attempt(h: &Harness, state_home: &Path, expiry: &str) {
    h.record(ID);
    h.vault(true, true, false);
    let mut state = h.state();
    state["sources"]["github"]["attempt"] =
        json!({"attempt_id": "attempt_1", "expires_at": expiry});
    write_journal(&state_home.join("cortexkit/account"), &state);
}

fn journal_repository_attempt(h: &Harness, expires_at: &str) -> Value {
    let mut state = if h.dir.path().join("relay.json").exists() {
        h.state()
    } else {
        json!({"sources":{"github":{}}})
    };
    let attempt = json!({"attempt_id": "attempt_1", "expires_at": expires_at});
    state["sources"]["github"]["attempt"] = attempt.clone();
    h.write_journal(&state);
    attempt
}

fn assert_no_new_authorization(h: &Harness, saved: &Value, prior_reads: usize) {
    let log = h.log();
    assert_eq!(
        log.matches("GET /v1/relay/github/connect/").count(),
        prior_reads,
        "credential work must not read the saved GitHub attempt"
    );
    assert!(!log.contains("POST /v1/relay/github/connect"));
    assert_eq!(h.browser.load(Ordering::SeqCst), 0);
    assert!(h.state()["sources"]["github"]["attempt"] == *saved);
}

#[tokio::test]
async fn rotate_does_not_read_or_abandon_an_open_repository_request() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[OLD], true, true)),
        mint(),
        revoke(OLD).requires_current(ID),
    ]);
    h.record_parent(OLD, support::MACHINE_ID);
    h.vault(true, true, false);
    let saved = journal_repository_attempt(&h, EXPIRY);
    let result = h
        .relay()
        .connect(
            "github",
            ConnectOptions {
                rotate: true,
                ..ConnectOptions::default()
            },
            |_| {},
        )
        .await;
    assert_no_new_authorization(&h, &saved, 0);
    assert!(result.is_ok());
    assert!(h.state()["sources"]["github"]["current"] == ID);
    assert!(h.log().contains("auth put") && h.log().contains("--replace"));
    h.finish();
}

#[tokio::test]
async fn missing_credential_is_repaired_without_reading_an_open_repository_request() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], true, false)),
        mint(),
    ]);
    h.vault(false, false, false);
    let saved = journal_repository_attempt(&h, EXPIRY);
    let result = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await;
    assert_no_new_authorization(&h, &saved, 0);
    assert!(result.is_ok());
    assert!(h.state()["sources"]["github"]["current"] == ID);
    assert!(h.log().contains("auth put"));
    h.finish();
}

#[tokio::test]
async fn unreadable_credential_is_repaired_without_starting_after_local_expiry() {
    let mut h = Harness::new(vec![step("GET", "/status", 200, status(&[ID], true, true))]);
    h.record(ID);
    h.vault(true, false, false);
    let saved = journal_repository_attempt(&h, "2000-01-01T00:00:00.000Z");
    let result = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await;
    assert_no_new_authorization(&h, &saved, 0);
    assert!(result.is_ok());
    assert!(h.log().contains("auth grant "));
    h.finish();
}

#[tokio::test]
async fn refused_credential_is_replaced_without_reading_a_service_ended_request_again() {
    use cortexkit_account_cli::relay::SavedConnection;

    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[OLD], true, true)),
        step("GET", "/connect/attempt_1", 200, attempt("expired")),
        step("GET", "/status", 200, status(&[OLD], true, true)),
        mint(),
        revoke(OLD).requires_current(ID),
    ]);
    h.record_parent(OLD, support::MACHINE_ID);
    h.vault(true, true, false);
    let saved = journal_repository_attempt(&h, EXPIRY);
    // A caller without terminal output learns the GitHub request ended but leaves it saved.
    let relay = h.relay();
    let first = relay
        .connect("github", ConnectOptions::default(), |_| {})
        .await;
    assert!(first.is_ok());
    assert_no_new_authorization(&h, &saved, 1);

    let result = relay
        .connect(
            "github",
            ConnectOptions {
                saved: SavedConnection::Refused,
                ..ConnectOptions::default()
            },
            |_| {},
        )
        .await;
    assert_no_new_authorization(&h, &saved, 1);
    assert!(result.is_ok());
    assert!(h.state()["sources"]["github"]["current"] == ID);
    assert!(h.log().contains("auth put") && h.log().contains("--replace"));
    h.finish();
}

#[test]
fn a_plain_connect_resumes_an_add_repositories_attempt_interrupted_by_unauthorized() {
    let mut connected = attempt("connected");
    connected["installations"] = json!([
        {"installation_id": 124, "account_login": "added-org", "repository_count": 4}
    ]);
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], true, true)),
        start(),
        step("GET", "/connect/attempt_1", 401, json!({"error": "unauthorized"})),
        step("GET", "/status", 200, status(&[ID], true, true)),
        step("GET", "/connect/attempt_1", 200, connected),
    ]);
    let state_home = cli_state_home(&h, true);
    h.record(ID);
    h.vault(true, true, false);
    write_journal(&state_home.join("cortexkit/account"), &h.state());

    let first = run_command(connect_command(
        &h,
        &state_home,
        "github",
        &["--add-repositories", "--json"],
    ));
    assert_eq!(first.code, Some(1), "{first:?}");
    assert!(!cli_relay_journal(&state_home)["sources"]["github"]["attempt"].is_null());

    let retry = run_command(connect_command(&h, &state_home, "github", &["--json"]));
    let mut installations = one_installation();
    installations.as_array_mut().unwrap().push(json!({
        "installation_id": 124, "account_login": "added-org", "repository_count": 4
    }));
    assert_eq!(retry.code, Some(0), "{retry:?}");
    assert_eq!(retry.lines, [resumed_event(), waiting_event(), done_event("connected", installations, 7)]);
    assert!(cli_relay_journal(&state_home)["sources"]["github"]["attempt"].is_null());
    h.finish();
}

#[test]
fn plain_connect_resumes_adding_repositories_on_a_working_connection() {
    let mut connected = attempt("connected");
    connected["installations"] = json!([
        {"installation_id": 124, "account_login": "added-org", "repository_count": 4}
    ]);
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], true, true)),
        step("GET", "/connect/attempt_1", 200, connected),
    ]);
    let state_home = cli_state_home(&h, true);
    save_add_repositories_attempt(&h, &state_home, EXPIRY);
    let run = run_command(connect_command(&h, &state_home, "github", &["--json"]));
    let mut installations = one_installation();
    installations.as_array_mut().unwrap().push(json!({
        "installation_id": 124, "account_login": "added-org", "repository_count": 4
    }));
    assert_eq!(run.code, Some(0));
    assert!(
        run.lines
            == [
                resumed_event(),
                waiting_event(),
                done_event("connected", installations, 7)
            ]
    );
    assert!(run.stderr.is_empty());
    assert!(cli_relay_journal(&state_home)["sources"]["github"]["attempt"].is_null());
    h.finish();
}

#[test]
fn ended_add_repositories_attempt_waits_for_terminal_notice_before_clearing() {
    let path = "/connect/attempt_1";
    for (expiry, poll) in [
        ("2000-01-01T00:00:00.000Z", None),
        (
            EXPIRY,
            Some(step("GET", path, 404, json!({"error":"attempt_not_found"}))),
        ),
        (EXPIRY, Some(step("GET", path, 200, attempt("expired")))),
    ] {
        let working_status = || step("GET", "/status", 200, status(&[ID], true, true));
        let mut steps = Vec::new();
        for _ in 0..2 {
            steps.push(working_status());
            steps.extend(poll.clone());
        }
        steps.extend([
            working_status(),
            start(),
            step("GET", "/connect/attempt_1", 200, attempt("connected")),
        ]);
        let mut h = Harness::new(steps);
        let state_home = cli_state_home(&h, true);
        save_add_repositories_attempt(&h, &state_home, expiry);

        let json = run_command(connect_command(&h, &state_home, "github", &["--json"]));
        let mut expected = if poll.is_some() {
            vec![resumed_event(), waiting_event()]
        } else {
            Vec::new()
        };
        expected.push(done_event("already_connected", one_installation(), 3));
        assert_eq!(json.code, Some(0));
        assert!(json.lines == expected);
        assert!(json.stderr.is_empty());
        assert!(!cli_relay_journal(&state_home)["sources"]["github"]["attempt"].is_null());

        let text = connect_command(&h, &state_home, "github", &[])
            .output()
            .unwrap();
        assert_eq!(text.status.code(), Some(0));
        let stdout = std::str::from_utf8(&text.stdout).unwrap();
        assert!(stdout.contains("The earlier request to add repositories has ended; run `ck account relay connect github --add-repositories` to start a new one."));
        assert!(cli_relay_journal(&state_home)["sources"]["github"]["attempt"].is_null());
        assert!(!h.dir.path().join("browser-opened.log").exists());

        let fresh = run_command(connect_command(
            &h,
            &state_home,
            "github",
            &["--json", "--add-repositories"],
        ));
        assert_eq!(fresh.code, Some(0));
        assert!(
            fresh.lines
                == [
                    link_event(),
                    waiting_event(),
                    done_event("connected", one_installation(), 3)
                ]
        );
        h.finish();
    }
}

#[test]
fn uncertain_saved_attempt_read_does_not_clear_or_replace_it() {
    let mut other_attempt = attempt("expired");
    other_attempt["attempt_id"] = json!("attempt_2");
    for (status_code, body, code, message) in [
        (
            500,
            json!({"error":"attempt_not_found"}),
            "attempt_not_found",
            "The GitHub connection attempt was not found.",
        ),
        (
            200,
            other_attempt,
            "invalid_response",
            "The webhook relay returned an unreadable response. Please try again.",
        ),
    ] {
        let mut h = Harness::new(vec![
            step("GET", "/status", 200, status(&[ID], true, true)),
            step("GET", "/connect/attempt_1", status_code, body),
        ]);
        let state_home = cli_state_home(&h, true);
        save_add_repositories_attempt(&h, &state_home, EXPIRY);
        let before = cli_relay_journal(&state_home)["sources"]["github"]["attempt"].clone();
        let run = run_command(connect_command(&h, &state_home, "github", &["--json"]));
        assert_eq!(run.code, Some(1));
        assert!(
            run.lines
                == [
                    resumed_event(),
                    waiting_event(),
                    refused_event(code, message)
                ]
        );
        assert!(cli_relay_journal(&state_home)["sources"]["github"]["attempt"] == before);
        h.finish();
    }
}

#[test]
fn a_newly_started_attempt_that_goes_missing_does_not_start_twice() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step(
            "GET",
            "/connect/attempt_1",
            404,
            json!({"error":"attempt_not_found"}),
        ),
    ]);
    let state_home = cli_state_home(&h, true);
    let run = run_command(connect_command(&h, &state_home, "github", &["--json"]));
    assert_eq!(run.code, Some(1));
    assert!(
        run.lines.last()
            == Some(&refused_event(
                "attempt_not_found",
                "The GitHub connection attempt was not found."
            ))
    );
    h.finish();
}

#[test]
fn relay_wait_uses_only_the_service_delay_or_suggests_trying_later() {
    for (header, body_wait, expected) in [
        (Some(17), Some(37), "GitHub is temporarily unavailable. The service asks you to wait 17 seconds before you try again."),
        (None, Some(37), "GitHub is temporarily unavailable. The service asks you to wait 37 seconds before you try again."),
        (None, None, "GitHub is temporarily unavailable. Try again later."),
    ] {
        let mut body = json!({"error":"github_unavailable"});
        if let Some(wait) = body_wait {
            body["retry_after_s"] = json!(wait);
        }
        let mut refusal = step("GET", "/status", 503, body);
        refusal.retry_after = header;
        let mut h = Harness::new(vec![refusal]);
        let state_home = cli_state_home(&h, true);
        let run = run_command(connect_command(&h, &state_home, "github", &["--json"]));
        assert_eq!(run.code, Some(1));
        assert!(run.lines == [with_cause(refused_event("github_unavailable", expected), "github_unavailable", "provider", None)]);
        assert!(run.stderr.is_empty());
        h.finish();
    }
}

#[cfg(unix)]
#[test]
fn only_github_status_explains_the_busy_connection_lock() {
    use std::os::fd::AsRawFd;

    let mut h = Harness::new(vec![]);
    let state_home = cli_state_home(&h, true);
    let lock_path = state_home.join("cortexkit/account/relay.lock");
    let lock = fs::File::create(&lock_path).unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let generic = "Another relay command is running, maybe one that waits for you in the browser. Finish it, or end it with Ctrl-C in its terminal. Then try again.";
    let github = "Another connection command is running. If you're connecting GitHub, finish the steps in your browser and terminal. Then check again.";
    for (verb, source, message) in [
        ("status", "github", github),
        ("status", GITHUB_APPS, generic),
        ("disconnect", "github", generic),
    ] {
        let run = run_command(relay_command(&h, &state_home, verb, source, &["--json"]));
        assert_eq!(run.code, Some(1));
        assert!(run.lines == [json!({"ok":false,"error":"busy","message":message,"progress":[]})]);
        assert!(run.stderr.contains(message));
    }
    h.finish();
}
