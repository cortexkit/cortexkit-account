use super::{connect_json_stream::*, *};
use cortexkit_account_cli::relay::StatusState;

const OWN: &str = "vault-own";
const REPLACEMENT: &str = "vault-replacement";
const OTHER: &str = "01K7AZ6Q3V8N9M2P4R00000077";
const REVOKED: &str = "01K7AZ6Q3V8N9M2P4R00000088";

fn switch_case(name: &str) -> Step {
    let record = include_str!("../fixtures/webhook-relay/disconnect.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|record| record["name"] == name)
        .unwrap();
    step_from_vector(&record, &[])
}

fn vault_key(
    verb: &str,
    source: &str,
    state: &str,
    shared: bool,
    member: Option<&str>,
    exit: i32,
) -> Value {
    let mut reply =
        json!({"v":1,"source":source,"state":state,"shared":shared,"future_field":true});
    if let Some(value) = member {
        reply[if state == "own" {
            "credential_id"
        } else {
            "reason"
        }] = json!(value);
    }
    json!({"verb":verb,"exit":exit,"reply":reply})
}

fn own(verb: &str, source: &str, id: &str, shared: bool) -> Value {
    vault_key(verb, source, "own", shared, Some(id), 0)
}

fn answers(h: &Harness, replies: &[Value]) {
    fs::write(
        h.dir.path().join("relay-key-replies.json"),
        json!(replies).to_string(),
    )
    .unwrap();
}

fn finish(h: &mut Harness) {
    h.finish();
    let left: Value =
        serde_json::from_slice(&fs::read(h.dir.path().join("relay-key-replies.json")).unwrap())
            .unwrap();
    assert_eq!(left, json!([]), "a vault command was skipped");
}

fn keys(h: &Harness, other_active: bool) {
    let key = |id, revoked_at_ms| {
        json!({
            "key_id":id,"public_key":"test","fingerprint":"test","label":"Computer",
            "created_at_ms":1,"last_used_at_ms":null,"revoked_at_ms":revoked_at_ms
        })
    };
    let mut entries = vec![
        key(support::MACHINE_ID, Value::Null),
        key(REVOKED, json!(10)),
    ];
    if other_active {
        entries.push(key(OTHER, Value::Null));
    }
    fs::write(
        h.dir.path().join("account-keys.json"),
        json!({"keys":entries}).to_string(),
    )
    .unwrap();
}

fn live(id: &str, shared: Option<&str>, other: bool) -> Value {
    let mut children = vec![child(id, Some(support::MACHINE_ID), None)];
    if let Some(shared) = shared {
        children.push(child(shared, Some(support::MACHINE_ID), None));
    }
    if other {
        children.push(child("other-own", Some(OTHER), None));
    }
    let mut ready = status(&[], true, true);
    ready["credentials"] = json!(children);
    ready
}

#[tokio::test]
async fn own_key_is_not_journaled_or_revoked_by_reconnect_rotate_or_disconnect() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, live(OWN, Some(OLD), false)),
        step("GET", "/status", 200, live(OWN, Some(OLD), false)),
        mint(),
        revoke(OLD),
        switch_case("disconnect"),
        switch_case("status-disconnected"),
        switch_case("disconnect-repeated"),
        switch_case("status-disconnected"),
    ]);
    h.record_parent(OLD, support::MACHINE_ID);
    h.vault(true, true, false);
    answers(
        &h,
        &[
            own("status", "github", OWN, true),
            own("ensure", "github", OWN, true),
            own("status", "github", OWN, true),
            own("replace", "github", REPLACEMENT, true),
            own("status", "github", REPLACEMENT, true),
            vault_key("ensure", "github", "off", true, None, 0),
            vault_key("status", "github", "off", true, None, 0),
            vault_key("ensure", "github", "off", true, None, 0),
        ],
    );
    let relay = h.relay();
    let outcome = relay
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert!(matches!(outcome.state, ConnectionState::AlreadyConnected));
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([OLD]));
    relay
        .connect(
            "github",
            ConnectOptions {
                rotate: true,
                ..Default::default()
            },
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
    let journal = h.state();
    for _ in 0..2 {
        let outcome = relay.disconnect("github", |_| {}).await.unwrap();
        assert!(outcome
            .message
            .starts_with("Disconnected. None of your computers gets GitHub events"));
        assert_eq!(h.state(), journal);
    }
    assert!(!h.log().contains("auth remove") && !h.log().contains("auth revoke-grant"));
    assert!(
        h.log().contains(" --replace"),
        "rotation must rewrite the existing shared entry"
    );
    assert!(
        h.log().find("auth relay-key github replace").unwrap() < h.log().find("auth put").unwrap()
    );
    finish(&mut h);
}

#[test]
fn new_vault_old_service_disconnect_is_retryable_and_does_not_remove_keys() {
    for source in ["github", GITHUB_APPS] {
        let mut h = Harness::new_for_source(source, vec![]);
        h.vault(true, true, false);
        answers(&h, &[own("status", source, OWN, true)]);
        let home = cli_state_home(&h, true);
        let journal = json!({"sources":{(source):{"current":OLD,"ids":[OLD]}}});
        write_journal(&home.join("cortexkit/account"), &journal);
        let run = run_text(relay_command(&h, &home, "disconnect", source, &["--json"]));
        assert_eq!(run.code, Some(4), "{run:?}");
        let reply: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(reply["error"], "disconnect_unavailable");
        assert_eq!(
            reply["message"],
            format!(
                "CortexKit can't disconnect {} right now. Try again later.",
                if source == "github" {
                    "GitHub"
                } else {
                    "GitHub Apps"
                }
            )
        );
        assert_eq!(
            h.log().lines().collect::<Vec<_>>(),
            [
                format!("http POST /v1/relay/{source}/disconnect HTTP/1.1"),
                format!("auth relay-key {source} status --json"),
            ]
        );
        let saved: Value =
            serde_json::from_slice(&fs::read(home.join("cortexkit/account/relay.json")).unwrap())
                .unwrap();
        assert_eq!(saved, journal);
        finish(&mut h);
    }
}

#[tokio::test]
async fn recovery_matches_only_the_cli_pending_request_with_own_keys_present() {
    let mut before = recovery_status(true);
    before["credentials"]
        .as_array_mut()
        .unwrap()
        .push(child(OWN, Some(support::MACHINE_ID), None));
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, before),
        revoke(OLD).requires_owned(),
    ]);
    h.pending(support::MACHINE_ID);
    keys(&h, false);
    answers(
        &h,
        &[
            own("status", "github", OWN, false),
            own("ensure", "github", OWN, false),
        ],
    );
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    let journal = h.state();
    assert_eq!(journal["sources"]["github"]["ids"], json!([]));
    assert!(journal["sources"]["github"].get("pending_mint").is_none());
    assert!(!journal.to_string().contains(OWN));
    finish(&mut h);
}

#[tokio::test]
async fn both_sources_reconnect_before_asking_the_vault_to_ensure() {
    for (source, status_case) in [
        ("github", "status-disconnected"),
        (GITHUB_APPS, "apps-status-disconnected"),
    ] {
        let mut off = switch_case(status_case);
        if source == "github" {
            // An installed app still appears in status while the account is switched off.
            let mut body = live(OWN, None, false);
            body["disconnected"] = json!(true);
            off.raw_body = None;
            off.body = body;
        }
        let mut reconnect = switch_case("reconnect");
        reconnect.path = format!("/v1/relay/{source}/reconnect");
        let mut h = Harness::new_for_source(source, vec![off, reconnect]);
        keys(&h, false);
        answers(
            &h,
            &[
                vault_key("status", source, "off", false, None, 0),
                own("ensure", source, OWN, false),
            ],
        );
        let outcome = h
            .relay()
            .connect(source, ConnectOptions::default(), |_| {})
            .await
            .unwrap();
        assert!(matches!(outcome.state, ConnectionState::Connected));
        assert!(
            h.log().find("/reconnect").unwrap()
                < h.log()
                    .find(&format!("auth relay-key {source} ensure"))
                    .unwrap()
        );
        finish(&mut h);
    }
}

#[tokio::test]
async fn switching_off_with_an_old_vault_also_removes_its_shared_key() {
    let mut h = Harness::new(vec![
        switch_case("disconnect"),
        step("GET", "/status", 200, status(&[OLD], true, false)),
        revoke(OLD).requires_owned(),
    ]);
    h.vault(true, true, false);
    let outcome = h.relay().disconnect("github", |_| {}).await.unwrap();
    assert!(outcome
        .message
        .starts_with("Disconnected. None of your computers gets GitHub events"));
    assert!(h.log().contains("auth remove --id relay:github"));
    assert!(h.log().contains("auth revoke-grant "));
    h.finish();
}

#[tokio::test]
async fn an_old_vault_can_switch_the_source_on_again() {
    let mut before = status(&[OLD], true, true);
    before["disconnected"] = json!(true);
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, before),
        switch_case("reconnect"),
    ]);
    h.record(OLD);
    h.vault(true, true, false);
    let outcome = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert!(matches!(outcome.state, ConnectionState::Connected));
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([OLD]));
    h.finish();
}

#[tokio::test]
async fn a_removed_computer_cannot_use_the_switch_or_fall_back_to_removal() {
    let mut h = Harness::new(vec![step(
        "POST",
        "/disconnect",
        401,
        json!({"error":"unauthorized"}),
    )]);
    h.record(OLD);
    h.vault(true, true, false);
    let journal = h.state();
    assert!(matches!(
        h.relay().disconnect("github", |_| {}).await,
        Err(cortexkit_account_cli::relay::Error::Unauthorized)
    ));
    assert_eq!(h.state(), journal);
    assert_eq!(h.log(), "http POST /v1/relay/github/disconnect HTTP/1.1\n");
    h.finish();
}

#[tokio::test]
async fn github_apps_disconnect_keeps_the_vault_key_with_the_recorded_switch_reply() {
    let mut h = Harness::new_for_source(
        GITHUB_APPS,
        vec![
            switch_case("apps-disconnect"),
            switch_case("apps-status-disconnected"),
        ],
    );
    answers(
        &h,
        &[
            own("status", GITHUB_APPS, OWN, false),
            vault_key("ensure", GITHUB_APPS, "off", false, None, 0),
        ],
    );
    let outcome = h.relay().disconnect(GITHUB_APPS, |_| {}).await.unwrap();
    assert!(matches!(outcome.state, StatusState::NotConnected));
    assert!(outcome
        .message
        .starts_with("Disconnected GitHub Apps. None of your computers gets events"));
    assert!(!h.dir.path().join("relay.json").exists());
    assert!(!h.log().contains("auth remove"));
    finish(&mut h);
}

#[tokio::test]
async fn shared_key_requires_another_active_computer_missing_from_fresh_status() {
    for (other_active, other_covered, already_own, key_list) in [
        (false, false, false, true), // One computer and a revoked computer.
        (true, false, false, true),  // A first connect gives the older computer a key.
        (true, false, true, true),   // A previous run got as far as ensure.
        (true, true, true, true),    // The shared key was retired and is not recreated.
        (true, true, false, true),   // The other computer received its key during ensure.
        (true, false, true, false),  // Cannot read the list: don't guess or fail connect.
    ] {
        let shared_mint = key_list && other_active && !other_covered;
        let before = if already_own {
            live(OWN, None, false)
        } else {
            status(&[], true, false)
        };
        let mut steps = vec![step("GET", "/status", 200, before)];
        if key_list && other_active {
            steps.push(step("GET", "/status", 200, live(OWN, None, other_covered)));
        }
        if shared_mint {
            steps.push(mint());
        }
        let mut h = Harness::new(steps);
        if key_list {
            keys(&h, other_active);
        }
        let before = if already_own {
            own("status", "github", OWN, false)
        } else {
            vault_key("status", "github", "none", false, Some("waiting"), 4)
        };
        answers(&h, &[before, own("ensure", "github", OWN, false)]);
        let outcome = h
            .relay()
            .connect("github", ConnectOptions::default(), |_| {})
            .await
            .unwrap();
        assert_eq!(
            matches!(outcome.state, ConnectionState::Connected),
            !already_own || shared_mint
        );
        assert_eq!(h.log().contains("auth put --id relay:github"), shared_mint);
        if shared_mint {
            assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
        } else {
            assert!(!h.dir.path().join("relay.json").exists());
        }
        assert!(
            fs::read_to_string(h.dir.path().join("machine-requests.log"))
                .unwrap()
                .lines()
                .any(|line| line == "/v1/machine/keys")
        );
        finish(&mut h);
    }
}

#[test]
fn status_off_wins_over_a_live_own_key_and_a_shared_entry() {
    let mut off = live(OWN, Some(OLD), true);
    off["disconnected"] = json!(true);
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, live(OWN, Some(OLD), true)),
        step("GET", "/status", 200, live(OWN, Some(OLD), true)),
        step("GET", "/status", 200, off.clone()),
        step("GET", "/status", 200, off),
    ]);
    h.vault(true, true, false);
    answers(
        &h,
        &[
            own("status", "github", OWN, true),
            own("status", "github", OWN, true),
            own("status", "github", OWN, true),
            own("status", "github", OWN, true),
        ],
    );
    let home = cli_state_home(&h, true);
    let status = |flags: &[&str]| run_text(relay_command(&h, &home, "status", "github", flags));
    let on = status(&["--json"]);
    let on: Value = serde_json::from_str(&on.stdout).unwrap();
    assert_eq!(on["outcome"]["state"], "connected");
    assert_eq!(on["outcome"]["own_key"], true);
    assert_eq!(on["outcome"]["shared_key"], true);
    assert!(on["outcome"].get("disconnected").is_none());
    let text = status(&[]).stdout;
    assert!(text.contains("This computer has its own key for GitHub events."));
    assert!(
        text.contains("A key that your computers shared before is still there. It ends by itself.")
    );
    let off = status(&["--json"]);
    let off: Value = serde_json::from_str(&off.stdout).unwrap();
    assert_eq!(off["outcome"]["state"], "not_connected");
    assert_eq!(off["outcome"]["disconnected"], true);
    assert_eq!(
        off["outcome"]["installations"],
        on["outcome"]["installations"]
    );
    let text = status(&[]).stdout;
    assert!(!text.contains(" key"), "{text}");
    assert!(text.contains("Run `ck account relay connect github` to switch it on again."));
    finish(&mut h);
}

#[test]
fn vault_failure_after_authorization_resumes_the_saved_attempt() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step("GET", "/connect/attempt_1", 200, attempt("connected")),
        step("GET", "/status", 200, status(&[], true, false)),
    ]);
    keys(&h, false);
    let waiting = vault_key("status", "github", "none", false, Some("waiting"), 4);
    answers(
        &h,
        &[
            waiting.clone(),
            vault_key("ensure", "github", "none", false, Some("unreachable"), 4),
            waiting,
            own("ensure", "github", OWN, false),
        ],
    );
    let home = cli_state_home(&h, true);
    let first = run_text(relay_command(&h, &home, "connect", "github", &["--json"]));
    assert_eq!(first.code, Some(1), "{first:?}");
    for text in [
        "could not reach the service",
        "Your GitHub authorization is saved",
        "again to continue",
    ] {
        assert!(first.stdout.contains(text), "{first:?}");
    }
    let journal = home.join("cortexkit/account/relay.json");
    let saved: Value = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
    assert_eq!(
        saved["sources"]["github"]["attempt"]["attempt_id"],
        "attempt_1"
    );
    assert_eq!(saved["sources"]["github"]["attempt"]["authorized"], true);
    let next = run_text(relay_command(&h, &home, "connect", "github", &["--json"]));
    assert_eq!(next.code, Some(0), "{next:?}");
    let events: Vec<Value> = next
        .stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        events
            .iter()
            .map(|event| event["event"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["saving", "done"]
    );
    assert_eq!(events.last().unwrap()["state"], "connected");
    let cleared: Value = serde_json::from_slice(&fs::read(journal).unwrap()).unwrap();
    assert!(cleared["sources"]["github"]["attempt"].is_null());
    finish(&mut h);
}

#[test]
fn helper_output_never_exposes_keys_or_tokens_in_cli_output_or_the_journal() {
    for valid_line in [true, false] {
        let mut h = Harness::new(vec![
            step("GET", "/status", 200, status(&[], false, false)),
            start(),
            step("GET", "/connect/attempt_1", 200, attempt("connected")),
        ]);
        let secrets = [
            SECRET,
            "worker.account.jwt",
            "test.permit",
            "machine-private-key",
        ];
        let injected = secrets.join(" ");
        let stderr = if valid_line {
            injected.as_str()
        } else {
            "error: Locked. Enter the vault's password with `ck auth unlock`."
        };
        let mut failure = if valid_line {
            vault_key("ensure", "github", "none", false, Some(&injected), 1)
        } else {
            json!({"verb":"ensure","exit":4})
        };
        failure["stderr"] = json!(stderr);
        answers(
            &h,
            &[
                vault_key("status", "github", "none", false, Some("waiting"), 4),
                failure,
            ],
        );
        let home = cli_state_home(&h, true);
        let run = run_text(relay_command(&h, &home, "connect", "github", &["--json"]));
        assert_eq!(run.code, Some(1), "{run:?}");
        assert!(run.stdout.contains("authorization is saved"));
        if !valid_line {
            assert!(run.stdout.contains("The Credential Vault is locked."));
        }
        let journal = fs::read_to_string(home.join("cortexkit/account/relay.json")).unwrap();
        for secret in secrets {
            assert!(!run.stdout.contains(secret));
            assert!(!run.stderr.contains(secret));
            assert!(!journal.contains(secret));
        }
        finish(&mut h);
    }
}

#[tokio::test]
async fn disconnected_mint_refusal_clears_the_shared_pending_request() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], true, false)),
        step("GET", "/status", 200, live(OWN, None, false)),
        switch_case("mint-disconnected"),
    ]);
    keys(&h, true);
    answers(
        &h,
        &[
            vault_key("status", "github", "none", false, Some("waiting"), 4),
            own("ensure", "github", OWN, false),
        ],
    );
    let error = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert_eq!(
        cortexkit_account_cli::relay::connect_refusal_code(&error),
        "source_disconnected"
    );
    assert!(h.state()["sources"]["github"].get("pending_mint").is_none());
    assert!(!h.log().contains("auth put"));
    finish(&mut h);
}

#[tokio::test]
async fn a_vault_from_before_own_keys_is_known_by_its_words_and_not_by_a_failure() {
    // Every released `ck-auth` ends an unknown command with exit code 1, like most failures.
    for old_help in [false, true] {
        let mut h = Harness::new(vec![step(
            "GET",
            "/status",
            200,
            status(&[OLD], true, true),
        )]);
        h.record(OLD);
        h.vault(true, true, false);
        if old_help {
            fs::write(h.dir.path().join("relay-key-before-050"), "").unwrap();
        }
        let outcome = h
            .relay()
            .connect("github", ConnectOptions::default(), |_| {})
            .await
            .unwrap();
        assert!(matches!(outcome.state, ConnectionState::AlreadyConnected));
        h.finish();
    }
    for (stderr, exit) in [
        ("error: the vault isn't running", 1),
        ("error: unknown verb 'relay-key'; see `ck auth --help`", 4),
        ("error: a file\nerror: unknown verb 'relay-key'", 1),
    ] {
        let mut h = Harness::new(vec![step(
            "GET",
            "/status",
            200,
            status(&[OLD], true, true),
        )]);
        h.record(OLD);
        h.vault(true, true, false);
        let journal = h.state();
        answers(&h, &[json!({"verb":"status","exit":exit,"stderr":stderr})]);
        let error = h
            .relay()
            .connect("github", ConnectOptions::default(), |_| {})
            .await
            .unwrap_err();
        assert!(
            matches!(error, cortexkit_account_cli::relay::Error::Vault { .. }),
            "{stderr}"
        );
        assert_eq!(h.state(), journal);
        assert!(!h.log().contains("/credentials"), "{}", h.log());
        finish(&mut h);
    }
}

#[test]
fn disconnect_says_that_github_is_disconnected_when_the_vault_cannot_answer() {
    let locked = "error: Locked. Enter the vault's password with `ck auth unlock`.";
    for replies in [
        vec![json!({"verb":"status","exit":4,"stderr":locked})],
        vec![
            own("status", "github", OWN, true),
            json!({"verb":"ensure","exit":4,"stderr":locked}),
        ],
    ] {
        let mut h = Harness::new(vec![switch_case("disconnect")]);
        h.vault(true, true, false);
        answers(&h, &replies);
        let home = cli_state_home(&h, true);
        let run = run_text(relay_command(
            &h,
            &home,
            "disconnect",
            "github",
            &["--json"],
        ));
        assert_ne!(run.code, Some(0));
        let reply: Value = serde_json::from_str(&run.stdout).unwrap();
        let message = reply["message"].as_str().unwrap();
        assert!(
            message.starts_with("GitHub is disconnected, but"),
            "{message}"
        );
        assert!(message.contains("ck auth unlock"), "{message}");
        assert!(!h.log().contains("auth remove"));
        finish(&mut h);
    }
}

#[tokio::test]
async fn an_own_key_that_an_older_version_took_in_is_let_go_and_never_revoked() {
    for rotate in [false, true] {
        let mut h = Harness::new(vec![step("GET", "/status", 200, live(OWN, None, false))]);
        h.record_parent(OWN, support::MACHINE_ID);
        h.vault(false, false, false);
        let (verb, id) = if rotate {
            ("replace", REPLACEMENT)
        } else {
            ("ensure", OWN)
        };
        answers(
            &h,
            &[
                own("status", "github", OWN, false),
                own(verb, "github", id, false),
            ],
        );
        let options = ConnectOptions {
            rotate,
            ..Default::default()
        };
        h.relay().connect("github", options, |_| {}).await.unwrap();
        let record = &h.state()["sources"]["github"];
        assert_eq!(record["ids"], json!([]), "{record}");
        assert!(record["current"].is_null());
        finish(&mut h);
    }
}

#[tokio::test]
async fn rotate_leaves_a_shared_key_that_another_computer_made() {
    let mut before = live(OWN, None, false);
    before["credentials"]
        .as_array_mut()
        .unwrap()
        .push(child(OLD, Some(OTHER), None));
    for journaled in [false, true] {
        let mut h = Harness::new(vec![step("GET", "/status", 200, before.clone())]);
        if journaled {
            h.record_parent(OLD, OTHER);
        }
        h.vault(true, true, false);
        answers(
            &h,
            &[
                own("status", "github", OWN, true),
                own("replace", "github", REPLACEMENT, true),
            ],
        );
        let options = ConnectOptions {
            rotate: true,
            ..Default::default()
        };
        h.relay().connect("github", options, |_| {}).await.unwrap();
        assert!(!h.log().contains("auth put"), "{}", h.log());
        finish(&mut h);
    }
}

#[tokio::test]
async fn a_key_list_without_this_computer_gives_no_reason_for_a_shared_key() {
    let mut h = Harness::new(vec![step("GET", "/status", 200, live(OWN, None, false))]);
    let list = json!({"keys":[{
        "key_id":OTHER,"public_key":"test","fingerprint":"test","label":"Computer",
        "created_at_ms":1,"last_used_at_ms":null,"revoked_at_ms":null
    }]});
    fs::write(h.dir.path().join("account-keys.json"), list.to_string()).unwrap();
    answers(
        &h,
        &[
            own("status", "github", OWN, false),
            own("ensure", "github", OWN, false),
        ],
    );
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert!(!h.log().contains("auth put"), "{}", h.log());
    finish(&mut h);
}

#[tokio::test]
async fn a_shared_key_saved_before_an_interruption_gets_its_read_access() {
    let mut h = Harness::new(vec![step(
        "GET",
        "/status",
        200,
        live(OWN, Some(OLD), false),
    )]);
    h.record_parent(OLD, support::MACHINE_ID);
    h.vault(true, false, false);
    answers(
        &h,
        &[
            own("status", "github", OWN, true),
            own("ensure", "github", OWN, true),
        ],
    );
    let outcome = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert!(matches!(outcome.state, ConnectionState::Connected));
    assert!(h.log().contains("auth grant "), "{}", h.log());
    finish(&mut h);
}

#[tokio::test]
async fn an_own_key_counts_only_as_this_computers() {
    let mut elsewhere = status(&[], true, true);
    elsewhere["credentials"] = json!([child(OWN, Some(OTHER), None)]);
    let mut h = Harness::new(vec![step("GET", "/status", 200, elsewhere)]);
    h.vault(false, false, false);
    answers(&h, &[own("status", "github", OWN, false)]);
    let outcome = h.relay().status("github", |_| {}).await.unwrap();
    assert_eq!(outcome.own_key, Some(false));
    assert!(!matches!(outcome.state, StatusState::Connected));
    finish(&mut h);
}

#[tokio::test]
async fn answers_about_something_else_are_not_taken() {
    let mut h = Harness::new(vec![step("GET", "/status", 200, live(OWN, None, false))]);
    h.vault(false, false, false);
    answers(&h, &[own("status", GITHUB_APPS, OWN, false)]);
    assert!(matches!(
        h.relay().status("github", |_| {}).await,
        Err(cortexkit_account_cli::relay::Error::Vault { .. })
    ));
    finish(&mut h);

    // The service says that the source is on after the request to switch it off.
    let mut h = Harness::new(vec![step(
        "POST",
        "/disconnect",
        200,
        json!({"disconnected":false}),
    )]);
    h.vault(true, true, false);
    assert!(matches!(
        h.relay().disconnect("github", |_| {}).await,
        Err(cortexkit_account_cli::relay::Error::InvalidResponse)
    ));
    assert_eq!(h.log(), "http POST /v1/relay/github/disconnect HTTP/1.1\n");
    h.finish();
}

/// The lines are what the vault's own command prints, recorded in its tests.
#[tokio::test]
async fn every_recorded_line_of_the_vaults_command_is_understood() {
    let recorded = include_str!("../fixtures/relay-own-key-v1/cli.jsonl");
    let mut seen = Vec::new();
    for line in recorded.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        assert_eq!(row["argv"][0], "relay-key");
        let reply: Value = serde_json::from_str(row["stdout"].as_str().unwrap()).unwrap();
        let id = reply["credential_id"].as_str().unwrap_or(OWN);
        let mut h = Harness::new(vec![step("GET", "/status", 200, live(id, None, false))]);
        h.vault(reply["shared"] == true, false, false);
        answers(
            &h,
            &[json!({"verb":"status","exit":row["exit"],"reply":reply})],
        );
        let outcome = h.relay().status("github", |_| {}).await.unwrap();
        seen.push((
            reply["state"].as_str().unwrap().to_owned(),
            outcome.own_key,
            outcome.shared_key,
        ));
        finish(&mut h);
    }
    let expected = [
        ("own", Some(true), Some(true)),
        ("off", Some(false), Some(true)),
        ("shared_only", Some(false), Some(true)),
        // Service Connections doesn't read own keys yet, so everything stays as it was.
        ("none", None, None),
    ]
    .map(|(state, own, shared)| (state.to_owned(), own, shared));
    assert_eq!(seen, expected);
}
