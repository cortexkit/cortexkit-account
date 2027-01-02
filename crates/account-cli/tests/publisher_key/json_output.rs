//! Runs the CLI as an app would, against the account, catalog and vault stand-ins.

use super::{catalog_claim::*, *};
use std::{
    io::{BufRead, BufReader},
    sync::mpsc,
    thread,
    time::Duration,
};

const DEVICE_URL: &str = "https://github.com/login/device";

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
    let mut args = vec!["--scope", scope, "--json"];
    args.extend(extra);
    let output = vault.run(account, catalog, &args, None);
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty(), "unexpected stderr");
    assert_json_not_logged(&output.stdout);
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert!(stdout.ends_with('\n'));
    let events = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (events, output.stdout)
}

fn assert_json_not_logged(bytes: &[u8]) {
    assert_not_logged(bytes);
    let text = String::from_utf8_lossy(bytes);
    for handle in ["<login_handle>", "step-up-handle"] {
        assert!(!text.contains(handle), "the sign-in handle was emitted");
    }
}

fn confirm() -> Value {
    json!({"event": "confirm"})
}

fn device_link(url: &str, code: &str) -> Value {
    json!({"event": "link", "step": "sign_in", "url": url, "code": code, "sensitive": true})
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
    let account = StandIn::new(combined_sign_in(PERSONAL, None, false));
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
        [
            confirm(),
            device_link(DEVICE_URL, "ABCD-EFGH"),
            waiting("sign_in")
        ]
    );
    assert_github_link(&events[3]);
    assert_eq!(
        events[4..],
        [waiting("github"), done(PERSONAL, &vault, false)]
    );
    assert!(!vault.root.path().join("browser.log").exists());
    vault.assert_calls(true);
    record("first-claim", &stdout);
    account.finish();
    catalog.finish();
}

#[test]
fn json_claimed_scope_without_keys_registers_the_first_key() {
    let vault = Vault::new(false);
    let account = account(None);
    let catalog = StandIn::new(vec![
        listed(json!([])),
        first(None, success_reply("first-key-personal")).status(201),
    ]);
    let (events, stdout) = run(&vault, &account, &catalog, SCOPE, &["--replace"], 0);
    assert_eq!(
        events,
        [
            confirm(),
            device_link(DEVICE_URL, "TEST-CODE"),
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
    let account = StandIn::new(recovery_sign_in(PERSONAL, None));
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
            device_link(DEVICE_URL, "ABCD-EFGH"),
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
    let account = StandIn::new(combined_sign_in(PERSONAL, None, false));
    let catalog = StandIn::new(vec![
        unclaimed(PERSONAL),
        claim_start(PERSONAL, None, "personal-start", false),
        poll("personal-start", "poll-github_login_mismatch"),
    ]);
    let (events, stdout) = run(&vault, &account, &catalog, PERSONAL, &[], 1);
    assert_eq!(events.len(), 6);
    assert_eq!(
        events[..3],
        [
            confirm(),
            device_link(DEVICE_URL, "ABCD-EFGH"),
            waiting("sign_in")
        ]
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
    let mut sign_in = single_key_sign_in(SCOPE, None);
    sign_in[1].reply = json!({"status": "denied", "error_code": "provider_denied"});
    let account = StandIn::new(sign_in);
    let catalog = StandIn::new(vec![listed(json!([]))]);
    let (events, stdout) = run(&vault, &account, &catalog, SCOPE, &[], 1);
    assert_eq!(events.len(), 4);
    assert_eq!(
        events[..3],
        [
            confirm(),
            device_link(DEVICE_URL, "TEST-CODE"),
            waiting("sign_in")
        ]
    );
    assert_refusal(&events[3], "sign_in_cancelled", None);
    record("sign-in-cancelled", &stdout);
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
    let account = account(None);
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
        [
            confirm(),
            device_link(DEVICE_URL, "TEST-CODE"),
            waiting("sign_in")
        ]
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
fn json_unsupported_methods_refuse_before_touching_the_vault_or_network() {
    let vault = Vault::new(false);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![]);
    for method in ["apple", "passkey", "email"] {
        let (events, stdout) = run(&vault, &account, &catalog, SCOPE, &["--method", method], 1);
        assert_eq!(events.len(), 1);
        assert_refusal(&events[0], "unsupported_method", None);
        if method == "apple" {
            record("unsupported-method", &stdout);
        }
    }
    assert!(!vault.root.path().join("argv.jsonl").exists());
    account.finish();
    catalog.finish();
}

#[test]
fn json_google_sign_in_uses_the_complete_link_and_still_shows_its_code() {
    let vault = Vault::new(true);
    let complete = "https://www.google.com/device?user_code=TEST-CODE";
    let account = StandIn::new(vec![
        Step::new("POST", "/v1/login/start", json!({
            "login_handle": "step-up-handle",
            "verification_uri": "https://www.google.com/device",
            "verification_uri_complete": complete,
            "user_code": "TEST-CODE",
            "expires_in": 60,
            "interval": 1,
        })).expect(|req| assert_eq!(req.body(), &json!({"method": "google", "intent": "catalog_key", "catalog_binding": binding(SCOPE, None, "first_key")}))),
        Step::new("POST", "/v1/login/poll", json!({"status": "complete", "attestation": ATTESTATION})),
    ]);
    let catalog = StandIn::new(vec![
        listed(json!([])),
        first(None, success_reply("first-key-personal")).status(201),
    ]);
    let (events, _) = run(
        &vault,
        &account,
        &catalog,
        SCOPE,
        &["--method", "google"],
        0,
    );
    assert_eq!(
        events,
        [
            confirm(),
            device_link(complete, "TEST-CODE"),
            waiting("sign_in"),
            done(SCOPE, &vault, false)
        ]
    );
    account.finish();
    catalog.finish();
}

#[test]
fn json_expired_claim_approval_streams_the_second_sign_in_link() {
    let vault = Vault::for_scope(PERSONAL, true);
    let mut sign_in = combined_sign_in(PERSONAL, None, false);
    sign_in.extend(single_key_sign_in(PERSONAL, None));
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
        [
            confirm(),
            device_link(DEVICE_URL, "ABCD-EFGH"),
            waiting("sign_in")
        ]
    );
    assert_github_link(&events[3]);
    assert_eq!(
        events[4..],
        [
            waiting("github"),
            device_link(DEVICE_URL, "TEST-CODE"),
            waiting("sign_in"),
            done(PERSONAL, &vault, false)
        ]
    );
    assert_eq!(account.requests().len(), 4);
    account.finish();
    catalog.finish();
}

#[test]
fn json_closing_stdin_stops_a_claim_poll_and_the_next_run_finishes() {
    let vault = Vault::for_scope(PERSONAL, false);
    let account = StandIn::new(combined_sign_in(PERSONAL, None, false));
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
    assert_eq!(read(), device_link(DEVICE_URL, "ABCD-EFGH"));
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

    let account = StandIn::new(single_key_sign_in(PERSONAL, None));
    let (events, _) = run(&vault, &account, &catalog, PERSONAL, &[], 0);
    assert_eq!(
        events,
        [
            device_link(DEVICE_URL, "TEST-CODE"),
            waiting("sign_in"),
            done(PERSONAL, &vault, false)
        ]
    );
    account.finish();
    catalog.finish();
}

#[test]
fn json_does_not_stream_a_claim_url_containing_the_account_bearer() {
    let vault = Vault::for_scope(PERSONAL, true);
    let account = StandIn::new(combined_sign_in(PERSONAL, None, false));
    let url = "https://github.com/login/oauth/authorize?client_id=Iv23liYJYQDHNotesltr&redirect_uri=https%3A%2F%2Fcatalog.example.test%2Fv1%2Fgithub%2Fclaim%2Fcallback&state=%3Caccount_jwt%3E";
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
        [
            confirm(),
            device_link(DEVICE_URL, "ABCD-EFGH"),
            waiting("sign_in")
        ]
    );
    assert_refusal(&events[3], "malformed_response", None);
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
    assert_eq!(samples.len(), 11);
}
