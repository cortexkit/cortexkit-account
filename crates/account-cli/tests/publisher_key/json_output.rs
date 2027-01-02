//! Runs the CLI as an app would, against the account, catalog and vault stand-ins.

use super::{
    browser::{self, Completion},
    catalog_claim::*,
    *,
};
use std::{
    io::{BufRead, BufReader},
    sync::mpsc,
    thread,
    time::Duration,
};

const DEFAULT_METHODS: Option<&[&str]> = Some(&["google", "github"]);

fn browser_key(scope: &str) -> StandIn {
    StandIn::new(browser::steps(
        scope,
        "github",
        DEFAULT_METHODS,
        Completion::Key,
    ))
}

fn browser_claim() -> StandIn {
    StandIn::new(browser::steps(
        PERSONAL,
        "github",
        DEFAULT_METHODS,
        Completion::Claim { recovery: false },
    ))
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/publisher-key-json-v1")
}

fn record(case: &str, stdout: &[u8]) {
    let path = fixtures().join(format!("{case}.jsonl"));
    if std::env::var_os("CK_ACCOUNT_RECORD_PUBLISHER_JSON").as_deref() == Some("1".as_ref()) {
        fs::create_dir_all(fixtures()).unwrap();
        fs::write(path, stdout).unwrap();
    } else {
        assert_eq!(stdout, fs::read(path).unwrap(), "changed sample: {case}");
    }
}

fn run(
    vault: &Vault,
    account: &StandIn,
    catalog: &StandIn,
    scope: &str,
    extra: &[&str],
    exit: i32,
) -> (Vec<Value>, Vec<u8>) {
    browser::save_enrollment(vault);
    let mut args = vec!["--scope", scope, "--json"];
    args.extend(extra);
    let output = vault.run(account, catalog, &args, None);
    stream(output, account, exit)
}

fn stream(output: Output, account: &StandIn, exit: i32) -> (Vec<Value>, Vec<u8>) {
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty(), "unexpected stderr");
    assert_json_not_logged(&output.stdout);
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    for request in account.requests() {
        if let Some(body) = request.body {
            for name in ["handoff_secret", "completion_code", "challenge", "sig_hex"] {
                if let Some(secret) = body[name].as_str() {
                    assert!(!stdout.contains(secret), "stdout exposed {name}");
                }
            }
        }
    }
    assert!(stdout.ends_with('\n'));
    let events = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    // The test server's ephemeral port is not part of the stdout protocol.
    (
        events,
        stdout
            .replace(&account.base, "https://account.example.test")
            .into_bytes(),
    )
}

fn assert_json_not_logged(bytes: &[u8]) {
    assert_not_logged(bytes);
    let text = String::from_utf8_lossy(bytes);
    for secret in ["<login_handle>", "step-up-handle", browser::OTHER_ACCOUNT] {
        assert!(
            !text.contains(secret),
            "the sign-in line exposed private data"
        );
    }
}

fn confirm() -> Value {
    json!({"event": "confirm"})
}

fn sign_in_link(account: &StandIn) -> Value {
    browser::link(&account.base, "github")
}

fn waiting(step: &str) -> Value {
    json!({"event": "waiting", "for": step})
}

fn done(scope: &str, vault: &Vault, already: bool) -> Value {
    json!({"event": "done", "scope": scope, "key_id": vault.key_id, "fingerprint": FINGERPRINT, "already": already})
}

fn assert_github_link(event: &Value) {
    let url = event["url"].as_str().unwrap();
    assert!(url.starts_with("https://github.com/login/oauth/authorize?"));
    assert_eq!(
        event,
        &json!({"event": "link", "step": "github", "url": url, "sensitive": true})
    );
}

fn assert_refusal(event: &Value, code: &str, retry_after_s: Option<u64>) {
    let message = event["message"].as_str().unwrap();
    assert!(!message.is_empty());
    for instruction in [
        "run the command",
        "ck account",
        "ck auth",
        "--org",
        "--replace",
    ] {
        assert!(!message.to_lowercase().contains(instruction), "{message}");
    }
    let mut expected = json!({"event": "refused", "code": code, "message": message});
    if let Some(seconds) = retry_after_s {
        expected["retry_after_s"] = json!(seconds);
    }
    assert_eq!(event, &expected);
}

fn register_after_claim() -> Step {
    key_post(
        first_path(PERSONAL),
        None,
        FOLLOWUP,
        success_reply("first-key-personal"),
    )
    .status(201)
}

#[test]
fn json_first_claim_streams_only_json_and_never_opens_either_browser_link() {
    let vault = Vault::for_scope(PERSONAL, false);
    let account = browser_claim();
    let catalog = StandIn::new(vec![
        unclaimed(PERSONAL),
        claim_start(PERSONAL, None, "personal-start", false),
        poll("personal-start", "personal-poll-claimed"),
        register_after_claim(),
    ]);
    let (events, stdout) = run(&vault, &account, &catalog, "@claimv-personal", &[], 0);
    assert_eq!(events.len(), 6);
    assert_eq!(
        events[..3],
        [confirm(), sign_in_link(&account), waiting("sign_in")]
    );
    assert_github_link(&events[3]);
    assert_eq!(
        events[4..],
        [waiting("github"), done(PERSONAL, &vault, false)]
    );
    assert!(!vault.root.path().join("browser.log").exists());
    vault.assert_calls_with_sign_in(true, true);
    record("first-claim", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_direct_claim_uses_the_computer_token_and_registers_without_a_github_link() {
    let vault = Vault::for_scope(PERSONAL, false);
    let account = browser_claim();
    let catalog = StandIn::new(vec![
        unclaimed(PERSONAL),
        browser::direct(PERSONAL, "direct-new-name"),
        register_after_claim(),
    ]);
    let (events, stdout) = run(&vault, &account, &catalog, PERSONAL, &[], 0);
    assert_eq!(
        events,
        [
            confirm(),
            sign_in_link(&account),
            waiting("sign_in"),
            done(PERSONAL, &vault, false)
        ]
    );
    assert_eq!(
        account
            .requests()
            .iter()
            .map(|r| r.path.as_str())
            .collect::<Vec<_>>(),
        [
            "/v1/machine/token/challenge",
            "/v1/machine/token",
            "/v1/machine/account",
            "/v1/machine/step-up/start",
            "/v1/machine/complete/challenge",
            "/v1/machine/complete",
        ]
    );
    assert!(!vault.root.path().join("browser.log").exists());
    record("direct-claim", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_direct_claim_refusal_stops_before_registering() {
    for (sample, reason) in [
        ("direct-login-mismatch", "github_login_mismatch"),
        ("direct-taken", "scope_taken"),
    ] {
        let vault = Vault::for_scope(PERSONAL, true);
        let account = browser_claim();
        let catalog = StandIn::new(vec![unclaimed(PERSONAL), browser::direct(PERSONAL, sample)]);
        let (events, stdout) = run(&vault, &account, &catalog, PERSONAL, &[], 1);
        assert_eq!(events.len(), 4);
        assert_eq!(
            events[..3],
            [confirm(), sign_in_link(&account), waiting("sign_in")]
        );
        assert_refusal(&events[3], reason, None);
        if sample == "direct-login-mismatch" {
            record("direct-refusal", &stdout);
        }
        assert_eq!(catalog.requests().len(), 2);
        account.finish();
        catalog.finish();
    }
}

#[test]
fn json_claim_start_requires_exactly_one_of_state_or_authorize_url() {
    let id = "bfec9508-b4cb-4b9d-9903-021dfb67661a";
    for reply in [
        json!({"attempt_id": id}),
        json!({"attempt_id": id, "state": "claimed", "authorize_url": "https://github.com/login/oauth/authorize"}),
        json!({"attempt_id": id, "state": "pending"}),
        json!({"attempt_id": id, "state": "refused"}),
    ] {
        let vault = Vault::for_scope(PERSONAL, true);
        let account = browser_claim();
        let catalog = StandIn::new(vec![
            unclaimed(PERSONAL),
            claim_start_request(PERSONAL, None, None)
                .status(201)
                .raw_reply(reply.to_string()),
        ]);
        let (events, _) = run(&vault, &account, &catalog, PERSONAL, &[], 1);
        assert_eq!(events.len(), 4);
        assert_refusal(&events[3], "malformed_response", None);
        assert_eq!(catalog.requests().len(), 2);
        account.finish();
        catalog.finish();
    }
}

#[test]
fn json_missing_followup_attestation_stops_before_claiming() {
    let vault = Vault::for_scope(PERSONAL, true);
    let account = StandIn::new(browser::steps(
        PERSONAL,
        "github",
        DEFAULT_METHODS,
        Completion::MissingFollowup,
    ));
    let catalog = StandIn::new(vec![unclaimed(PERSONAL)]);
    let (events, _) = run(&vault, &account, &catalog, PERSONAL, &[], 1);
    assert_eq!(events.len(), 4);
    assert_refusal(&events[3], "malformed_response", None);
    assert_eq!(catalog.requests().len(), 1);
    account.finish();
    catalog.finish();
}

#[test]
fn json_claimed_scope_without_keys_registers_the_first_key() {
    let vault = Vault::new(false);
    let account = browser_key(SCOPE);
    let catalog = StandIn::new(vec![
        listed(json!([])),
        first(None, success_reply("first-key-personal")).status(201),
    ]);
    let (events, stdout) = run(&vault, &account, &catalog, SCOPE, &["--replace"], 0);
    assert_eq!(
        events,
        [
            confirm(),
            sign_in_link(&account),
            waiting("sign_in"),
            done(SCOPE, &vault, false)
        ]
    );
    record("first-key", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_existing_key_reports_already_without_sign_in() {
    let vault = Vault::new(true);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![listed(json!([
        success_reply("first-key-personal")["key"]
    ]))]);
    let (events, stdout) = run(&vault, &account, &catalog, SCOPE, &[], 0);
    assert_eq!(events, [confirm(), done(SCOPE, &vault, true)]);
    assert!(account.requests().is_empty());
    assert_eq!(catalog.requests().len(), 1);
    record("already-registered", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_other_key_refuses_before_any_link_or_catalog_write() {
    let vault = Vault::for_scope(PERSONAL, false);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![scope_with_other_keys(PERSONAL)]);
    let (events, stdout) = run(&vault, &account, &catalog, PERSONAL, &[], 1);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], confirm());
    assert_refusal(&events[1], "other_key_exists", None);
    assert!(account.requests().is_empty());
    assert_eq!(catalog.requests().len(), 1);
    vault.assert_calls(true);
    record("other-key-exists", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_replace_recovers_a_scope_with_another_current_key() {
    let vault = Vault::for_scope(PERSONAL, false);
    let account = StandIn::new(browser::steps(
        PERSONAL,
        "github",
        DEFAULT_METHODS,
        Completion::Claim { recovery: true },
    ));
    let catalog = StandIn::new(vec![
        scope_with_other_keys(PERSONAL),
        claim_start(PERSONAL, None, "start-scope-taken", false),
        recover_post(PERSONAL, None, RECOVERY_FOLLOWUP, "recover-key-personal"),
    ]);
    let (events, stdout) = run(&vault, &account, &catalog, PERSONAL, &["--replace"], 0);
    assert_eq!(
        events,
        [
            confirm(),
            sign_in_link(&account),
            waiting("sign_in"),
            done(PERSONAL, &vault, false)
        ]
    );
    assert_eq!(catalog.requests().len(), 3);
    record("replace", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_replace_recovers_after_direct_scope_taken_only_for_the_owner() {
    for (case, exit) in [
        ("recover-key-personal", 0),
        ("attestation-invalid-wrong-account", 1),
    ] {
        let vault = Vault::for_scope(PERSONAL, true);
        let account = StandIn::new(browser::steps(
            PERSONAL,
            "github",
            DEFAULT_METHODS,
            Completion::Claim { recovery: true },
        ));
        let catalog = StandIn::new(vec![
            scope_with_other_keys(PERSONAL),
            browser::direct(PERSONAL, "direct-taken"),
            recover_post(PERSONAL, None, RECOVERY_FOLLOWUP, case),
        ]);
        let (events, _) = run(&vault, &account, &catalog, PERSONAL, &["--replace"], exit);
        assert_eq!(events.len(), 4);
        assert_eq!(
            events[..3],
            [confirm(), sign_in_link(&account), waiting("sign_in")]
        );
        if exit == 0 {
            assert_eq!(events[3], done(PERSONAL, &vault, false));
        } else {
            assert_refusal(&events[3], "attestation_invalid", None);
            assert!(events[3]["message"]
                .as_str()
                .unwrap()
                .contains("another account"));
        }
        account.finish();
        catalog.finish();
    }
}

#[test]
fn replace_without_json_is_a_usage_error() {
    let vault = Vault::new(false);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![]);
    let output = vault.run(&account, &catalog, &["--scope", SCOPE, "--replace"], None);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--json"));
    assert!(!vault.root.path().join("argv.jsonl").exists());
    account.finish();
    catalog.finish();
}

#[test]
fn json_github_claim_refusal_ends_the_stream_without_registering() {
    let vault = Vault::for_scope(PERSONAL, true);
    let account = browser_claim();
    let catalog = StandIn::new(vec![
        unclaimed(PERSONAL),
        claim_start(PERSONAL, None, "personal-start", false),
        poll("personal-start", "poll-github_login_mismatch"),
    ]);
    let (events, stdout) = run(&vault, &account, &catalog, PERSONAL, &[], 1);
    assert_eq!(events.len(), 6);
    assert_eq!(
        events[..3],
        [confirm(), sign_in_link(&account), waiting("sign_in")]
    );
    assert_github_link(&events[3]);
    assert_eq!(events[4], waiting("github"));
    assert_refusal(&events[5], "github_login_mismatch", None);
    record("github-refused", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_account_sign_in_cancelled_is_a_refusal() {
    let vault = Vault::new(true);
    let account = StandIn::new(browser::steps(
        SCOPE,
        "github",
        DEFAULT_METHODS,
        Completion::Declined,
    ));
    let catalog = StandIn::new(vec![listed(json!([]))]);
    let (events, stdout) = run(&vault, &account, &catalog, SCOPE, &[], 1);
    assert_eq!(events.len(), 4);
    assert_eq!(
        events[..3],
        [confirm(), sign_in_link(&account), waiting("sign_in")]
    );
    assert_refusal(&events[3], "sign_in_cancelled", None);
    record("sign-in-cancelled", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_sign_in_to_another_account_refuses_before_signing() {
    let vault = Vault::new(true);
    let account = StandIn::new(browser::steps(
        SCOPE,
        "github",
        DEFAULT_METHODS,
        Completion::OtherAccount,
    ));
    let catalog = StandIn::new(vec![listed(json!([]))]);
    let (events, stdout) = run(&vault, &account, &catalog, SCOPE, &[], 1);
    assert_eq!(events.len(), 4);
    assert_refusal(&events[3], "account_mismatch", None);
    assert!(events[3]["message"]
        .as_str()
        .unwrap()
        .contains("different CortexKit account"));
    record("other-account", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_vault_decline_is_not_confirmed() {
    let vault = Vault::new(false);
    vault.configure("codes", json!({"vault_refuses": {"mint-signing-key": 7}}));
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![]);
    let (events, stdout) = run(&vault, &account, &catalog, SCOPE, &[], 1);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], confirm());
    assert_refusal(&events[1], "not_confirmed", None);
    record("not-confirmed", &stdout);
    account.finish();
    catalog.finish();
}
#[test]
fn json_former_key_is_not_reported_as_registered() {
    let vault = Vault::for_scope(PERSONAL, true);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![scope_with_this_key_at(PERSONAL, 0)]);
    let (events, stdout) = run(&vault, &account, &catalog, PERSONAL, &[], 1);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], confirm());
    assert_refusal(&events[1], "former_key", None);
    record("former-key", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_rate_limit_keeps_the_retry_after_delay() {
    let vault = Vault::new(true);
    let account = browser_key(SCOPE);
    let catalog = StandIn::new(vec![
        listed(json!([])),
        first(None, refusal("rate_limited", Some(ATTESTATION)))
            .status(429)
            .header("Retry-After", "37"),
    ]);
    let (events, stdout) = run(&vault, &account, &catalog, SCOPE, &[], 1);
    assert_eq!(events.len(), 4);
    assert_eq!(
        events[..3],
        [confirm(), sign_in_link(&account), waiting("sign_in")]
    );
    assert_refusal(&events[3], "rate_limited", Some(37));
    record("rate-limited", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_catalog_transport_failure_has_its_own_code() {
    let vault = Vault::new(true);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![listed(json!([])).disconnect()]);
    let (events, stdout) = run(&vault, &account, &catalog, SCOPE, &[], 1);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], confirm());
    assert_refusal(&events[1], "catalog_unreachable", None);
    record("catalog-unreachable", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_computer_without_an_account_refuses_before_touching_the_vault_or_network() {
    let vault = Vault::new(false);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![]);
    let output = vault.run(&account, &catalog, &["--scope", SCOPE, "--json"], None);
    let (events, stdout) = stream(output, &account, 1);
    assert_eq!(events.len(), 1);
    assert_refusal(&events[0], "not_signed_in", None);
    record("not-signed-in", &stdout);
    assert!(!vault.root.path().join("argv.jsonl").exists());
    account.finish();
    catalog.finish();
}

#[test]
fn json_sign_in_link_names_the_method_sent_to_the_browser() {
    for (method, methods) in [
        ("github", DEFAULT_METHODS),
        ("email", Some(["email", "passkey", "google"].as_slice())),
        ("google", None),
        ("apple", None),
        ("passkey", None),
        ("email", None),
    ] {
        let vault = Vault::new(true);
        let account = StandIn::new(browser::steps(SCOPE, method, methods, Completion::Key));
        let catalog = StandIn::new(vec![
            listed(json!([])),
            first(None, success_reply("first-key-personal")).status(201),
        ]);
        let explicit = ["--method", method];
        let args = if methods.is_some() {
            &[][..]
        } else {
            &explicit[..]
        };
        let (events, stdout) = run(&vault, &account, &catalog, SCOPE, args, 0);
        assert_eq!(
            events,
            [
                confirm(),
                browser::link(&account.base, method),
                waiting("sign_in"),
                done(SCOPE, &vault, false)
            ]
        );
        let requests = account.requests();
        let sent = requests
            .iter()
            .find(|r| r.path == "/v1/machine/step-up/start")
            .unwrap();
        assert_eq!(events[1]["method"], sent.body()["method"]);
        if method == "email" && methods.is_none() {
            record("email-sign-in", &stdout);
        }
        account.finish();
        catalog.finish();
    }
}

#[test]
fn json_account_without_a_known_method_refuses_without_a_link() {
    let vault = Vault::new(true);
    let mut discovery = browser::steps(SCOPE, "github", Some(&["future-method"]), Completion::Key);
    discovery.truncate(3);
    let account = StandIn::new(discovery);
    let catalog = StandIn::new(vec![listed(json!([]))]);
    let (events, _) = run(&vault, &account, &catalog, SCOPE, &[], 1);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], confirm());
    assert_refusal(&events[1], "method_cannot_confirm", None);
    account.finish();
    catalog.finish();
}

#[test]
fn json_expired_claim_approval_streams_the_second_sign_in_link() {
    let vault = Vault::for_scope(PERSONAL, true);
    let mut sign_in = browser::steps(
        PERSONAL,
        "github",
        DEFAULT_METHODS,
        Completion::Claim { recovery: false },
    );
    sign_in.extend(browser::steps(
        PERSONAL,
        "github",
        DEFAULT_METHODS,
        Completion::Key,
    ));
    let account = StandIn::new(sign_in);
    let catalog = StandIn::new(vec![
        unclaimed(PERSONAL),
        claim_start(PERSONAL, None, "personal-start", false),
        poll("personal-start", "personal-poll-claimed"),
        registered_refusal("attestation-invalid-wrong-account"),
        key_post(
            first_path(PERSONAL),
            None,
            ATTESTATION,
            success_reply("first-key-personal"),
        )
        .status(201),
    ]);
    let (events, _) = run(
        &vault,
        &account,
        &catalog,
        PERSONAL,
        &["--catalog-claim-test-age-seconds", "300"],
        0,
    );
    assert_eq!(events.len(), 8);
    assert_eq!(
        events[..3],
        [confirm(), sign_in_link(&account), waiting("sign_in")]
    );
    assert_github_link(&events[3]);
    assert_eq!(
        events[4..],
        [
            waiting("github"),
            sign_in_link(&account),
            waiting("sign_in"),
            done(PERSONAL, &vault, false)
        ]
    );
    assert_eq!(account.requests().len(), 12);
    account.finish();
    catalog.finish();
}

#[test]
fn json_closing_stdin_stops_a_claim_poll_and_the_next_run_finishes() {
    let vault = Vault::for_scope(PERSONAL, false);
    browser::save_enrollment(&vault);
    let account = browser_claim();
    let (at_poll, polling) = mpsc::channel();
    let (reply, hold_reply) = mpsc::channel::<()>();
    let catalog = StandIn::new(vec![
        unclaimed(PERSONAL),
        claim_start(PERSONAL, None, "personal-start", false),
        poll("personal-start", "personal-poll-claimed")
            .disconnect()
            .expect(move |req| {
                assert!(req.header("authorization").is_none());
                at_poll.send(()).unwrap();
                // The claim has been approved but the CLI hasn't received its answer yet.
                let _ = hold_reply.recv();
            }),
        listed_scope(format!("/v1/scopes/{PERSONAL}"), json!([])),
        key_post(
            first_path(PERSONAL),
            None,
            ATTESTATION,
            success_reply("first-key-personal"),
        )
        .status(201),
    ]);
    let mut child = vault
        .command(&account, &catalog, &["--scope", PERSONAL, "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (line, lines) = mpsc::channel();
    let reader = thread::spawn(move || {
        for value in BufReader::new(stdout).lines() {
            if line.send(value.unwrap()).is_err() {
                break;
            }
        }
    });
    let read = || -> Value {
        let line = lines.recv_timeout(Duration::from_secs(100)).unwrap();
        assert_json_not_logged(line.as_bytes());
        serde_json::from_str(&line).unwrap()
    };
    assert_eq!(read(), confirm());
    assert_eq!(read(), sign_in_link(&account));
    assert_eq!(read(), waiting("sign_in"));
    assert_github_link(&read());
    assert_eq!(read(), waiting("github"));
    polling.recv_timeout(Duration::from_secs(100)).unwrap();
    drop(child.stdin.take());
    // The test waits for EOF, not for the CLI to run for some expected length of time. The
    // deadline keeps a broken implementation from hanging the suite against the held reply.
    let end = lines.recv_timeout(Duration::from_secs(30));
    if end.is_ok() || end == Err(mpsc::RecvTimeoutError::Timeout) {
        let _ = child.kill();
    }
    let output = child.wait_with_output().unwrap();
    drop(reply);
    reader.join().unwrap();
    assert_eq!(
        end,
        Err(mpsc::RecvTimeoutError::Disconnected),
        "unexpected line or still running after stdin closed"
    );
    vault.checked_output(&output);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    assert_eq!(catalog.requests().len(), 3);
    account.finish();

    let account = browser_key(PERSONAL);
    let (events, _) = run(&vault, &account, &catalog, PERSONAL, &[], 0);
    assert_eq!(
        events,
        [
            sign_in_link(&account),
            waiting("sign_in"),
            done(PERSONAL, &vault, false)
        ]
    );
    account.finish();
    catalog.finish();
}

#[test]
fn json_does_not_stream_bearers_or_attestations_in_claim_links() {
    for secret in ["<account_jwt>", "<claim_attestation>", FOLLOWUP] {
        let vault = Vault::for_scope(PERSONAL, true);
        let account = browser_claim();
        let url = format!("https://github.com/login/oauth/authorize?client_id=Iv23liYJYQDHNotesltr&redirect_uri=https%3A%2F%2Fcatalog.example.test%2Fv1%2Fgithub%2Fclaim%2Fcallback&state={}",
            secret.replace('<', "%3C").replace('>', "%3E"));
        let catalog = StandIn::new(vec![
            unclaimed(PERSONAL),
            claim_start_request(PERSONAL, None, None)
                .status(201)
                .raw_reply(
                    json!({
                        "attempt_id": "bfec9508-b4cb-4b9d-9903-021dfb67661a", "authorize_url": url,
                    })
                    .to_string(),
                ),
        ]);
        let (events, _) = run(&vault, &account, &catalog, PERSONAL, &[], 1);
        assert_eq!(events.len(), 4);
        assert_eq!(
            events[..3],
            [confirm(), sign_in_link(&account), waiting("sign_in")]
        );
        assert_refusal(&events[3], "malformed_response", None);
        account.finish();
        catalog.finish();
    }
}

#[test]
fn json_does_not_stream_the_handoff_secret_as_an_open_token() {
    let vault = Vault::new(true);
    let account = StandIn::new(browser::steps(
        SCOPE,
        "github",
        DEFAULT_METHODS,
        Completion::ReflectedHandoffSecret,
    ));
    let catalog = StandIn::new(vec![listed(json!([]))]);
    let (events, _) = run(&vault, &account, &catalog, SCOPE, &[], 1);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0], confirm());
    assert_refusal(&events[1], "malformed_response", None);
    account.finish();
    catalog.finish();
}

#[test]
fn json_samples_match_their_checksums() {
    let dir = fixtures();
    let checksums = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    let mut checked = Vec::new();
    for line in checksums.lines() {
        let (expected, name) = line.split_once("  ").unwrap();
        let bytes = fs::read(dir.join(name)).unwrap();
        assert_eq!(format!("{:x}", Sha256::digest(bytes)), expected, "{name}");
        checked.push(name.to_owned());
    }
    let mut samples: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".jsonl"))
        .collect();
    samples.sort();
    assert_eq!(checked, samples);
    assert_eq!(samples.len(), 16);
}
