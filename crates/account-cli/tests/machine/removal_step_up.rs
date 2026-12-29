use super::*;
use std::cell::Cell;
use support::standin::{StandIn, Step, OTHER_KEY_ID};

const CHALLENGE: &str = "/v1/machine/complete/challenge";
const COMPLETE: &str = "/v1/machine/complete";

fn recorded_replies() -> Vec<Value> {
    serde_json::from_str(include_str!("../fixtures/removals-other-v1/replies.json")).unwrap()
}

#[test]
fn removal_completion_accepts_only_the_recorded_attestation_object() {
    let replies = recorded_replies();
    for step in [12, 29, 44, 52, 62] {
        let reply = replies.iter().find(|row| row["step"] == step).unwrap();
        assert_eq!(reply["route"], "POST /v1/machine/complete");
        let body = reply["reply_bytes"]
            .as_str()
            .unwrap()
            .replace("${ATTESTATION}", "local-placeholder");
        assert!(
            serde_json::from_str::<RemovalCompletion>(&body).is_ok(),
            "step {step}"
        );
        assert!(
            serde_json::from_str::<Completed>(&body).is_err(),
            "step {step}"
        );
    }
    for (case, body) in [
        ("empty", r#"{"attestation":""}"#),
        ("missing", r#"{}"#),
        ("duplicate", r#"{"attestation":"x","attestation":"x"}"#),
        (
            "escaped duplicate",
            r#"{"attestation":"x","\u0061ttestation":"x"}"#,
        ),
        ("extra", r#"{"attestation":"x","extra":null}"#),
        ("human token", r#"{"attestation":"x","jwt":"x"}"#),
        (
            "enrollment token",
            r#"{"attestation":"x","enrollment_authorization":"x"}"#,
        ),
        ("array", r#"["x"]"#),
    ] {
        assert!(
            serde_json::from_str::<RemovalCompletion>(body).is_err(),
            "{case}"
        );
    }
}

fn start(base: &str, flow: &str, paste: bool) -> Start {
    let token = random_secret();
    Start {
        flow_id: flow.into(),
        approval_url: format!("{base}/v1/machine/enroll?flow_id={flow}&open_token={token}").into(),
        open_token: token.into(),
        comparison_phrase: "1234-abcd-ef01".to_owned().into(),
        paste_user_code: paste.then(|| "ABCD-EFGH".to_owned().into()),
        expires_at_ms: now_ms() + 60_000,
    }
}

fn browser_get(port: u16, path: &str) -> String {
    let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        socket,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    )
    .unwrap();
    let mut result = String::new();
    socket.read_to_string(&mut result).unwrap();
    result
}

fn follow_handback(port: u16, path: &str) -> String {
    let redirect = browser_get(port, path);
    assert!(redirect.starts_with("HTTP/1.1 303"));
    let clean = redirect
        .lines()
        .find_map(|line| line.strip_prefix("Location: "));
    assert!(
        clean == Some("/machine-enroll/done"),
        "callback must redirect without a query"
    );
    let page = browser_get(port, clean.unwrap());
    assert!(page.starts_with("HTTP/1.1 200"));
    let headers = |reply: &str| {
        for header in [
            "Cache-Control: no-store",
            "Referrer-Policy: no-referrer",
            "Content-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
            "X-Frame-Options: DENY",
            "Content-Type: text/html; charset=utf-8",
        ] {
            assert!(reply.lines().any(|line| line == header), "missing {header}");
        }
    };
    headers(&redirect);
    headers(&page);
    page
}

async fn code_handback<'a>(
    client: &AccountClient,
    start: &'a Start,
    code: &str,
) -> RemovalHandback<'a> {
    let handoff = Handoff::loopback().unwrap();
    let listener = handoff.listener.as_ref().unwrap();
    let port = listener.port;
    let callback = format!(
        "/machine-enroll/complete?flow={}&secret={}&code={code}",
        start.flow_id, listener.secret
    );
    let browser = tokio::task::spawn_blocking(move || follow_handback(port, &callback));
    let received = tokio::time::timeout(
        Duration::from_secs(10),
        handoff.receive_removal(client, start, true),
    )
    .await
    .unwrap()
    .unwrap();
    let page = browser.await.unwrap();
    assert!(page.contains("Return to your terminal to check the result."));
    assert!(!page.contains("Sign-in cancelled."));
    received
}

#[tokio::test]
async fn removal_browser_decline_requires_a_matching_single_answer() {
    let replies = recorded_replies();
    let recorded = replies.iter().find(|row| row["step"] == 48).unwrap();
    let server = StandIn::new(vec![]);
    let client = server.client();
    let handoff = Handoff::loopback().unwrap();
    let listener = handoff.listener.as_ref().unwrap();
    let port = listener.port;
    let recorded_url = recorded["headers"]["location"]
        .as_str()
        .unwrap()
        .replace("${HANDOFF_SECRET}", &listener.secret);
    let recorded_url = reqwest::Url::parse(&recorded_url).unwrap();
    let flow = recorded_url
        .query_pairs()
        .find(|(name, _)| name == "flow")
        .unwrap()
        .1
        .into_owned();
    let callback = format!("{}?{}", recorded_url.path(), recorded_url.query().unwrap());
    let invalid = [
        format!("{callback}&code={}", random_secret()),
        format!("{callback}&err%6fr=declined"),
        callback.replace(&listener.secret, &random_secret()),
        callback.replace(&flow, MACHINE_ID),
        callback.replace("error=declined", "error=failed"),
    ];
    let browser = tokio::task::spawn_blocking(move || {
        for path in invalid {
            assert!(browser_get(port, &path).starts_with("HTTP/1.1 410"));
        }
        follow_handback(port, &callback)
    });
    let started = start(&server.base, &flow, false);
    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        handoff.receive_removal(&client, &started, true),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, Err(RemovalHandoffError::Declined)));
    assert_eq!(
        outcome.err().unwrap().to_string(),
        "The sign-in was cancelled in the browser. Nothing was removed."
    );
    let page = browser.await.unwrap();
    assert!(page.contains("Sign-in cancelled. Nothing was removed. Return to your terminal."));
    assert!(!page.contains("Return to your terminal to check the result."));
    assert!(server.requests().is_empty());
    server.finish();
}

struct CountSigner(Cell<usize>);

impl MachineSigner for CountSigner {
    fn public_key(&self) -> Result<String, Error> {
        TestSigner.public_key()
    }

    fn sign(&self, payload: &[u8]) -> Result<Signature, Error> {
        self.0.set(self.0.get() + 1);
        TestSigner.sign(payload)
    }
}

fn challenge_payload(code: &str) -> Value {
    json!({
        "account": ACCOUNT,
        "purpose": "machine_complete",
        "flow_id": MACHINE_ID,
        "key_fingerprint": fingerprint(PUBLIC).unwrap(),
        "completion_code_hash": hash(&raw_secret(code).unwrap()),
        "signed_in_as": {"method": "github", "email": null, "github_login": "synthetic"},
    })
}

fn challenge_step(payload: &Value, code: &str) -> Step {
    let code = code.to_owned();
    Step::new(
        "POST",
        CHALLENGE,
        json!({"challenge": sealed_payload(payload), "expires_at_ms": now_ms() + 60_000}),
    )
    .expect(move |req| {
        assert!(req.bearer().is_none());
        assert!(
            req.body() == &json!({"flow_id": MACHINE_ID, "completion_code": code}),
            "completion challenge used the wrong binding"
        );
    })
}

#[tokio::test]
async fn removal_completion_refuses_unbound_challenges_before_signing() {
    for (field, wrong) in [
        ("account", json!(OTHER_KEY_ID)),
        ("flow_id", json!(OTHER_KEY_ID)),
        ("key_fingerprint", json!("0".repeat(64))),
        ("completion_code_hash", json!("0".repeat(64))),
    ] {
        let code = random_secret();
        let mut payload = challenge_payload(&code);
        payload[field] = wrong;
        let server = StandIn::new(vec![challenge_step(&payload, &code)]);
        let client = server.client();
        let started = start(&server.base, MACHINE_ID, false);
        let handback = code_handback(&client, &started, &code).await;
        let signer = CountSigner(Cell::new(0));
        let result = complete_removal(&client, &signer, handback, ACCOUNT, OTHER_KEY_ID).await;
        assert_eq!(signer.0.get(), 0, "signed despite a wrong {field}");
        if field == "account" {
            assert!(matches!(
                result,
                Err(RemovalCompletionError::Failed(
                    Error::AccountMismatch { .. }
                ))
            ));
        } else {
            assert!(
                matches!(result, Err(RemovalCompletionError::Failed(Error::Invalid))),
                "accepted wrong {field}"
            );
        }
        assert_eq!(server.requests().len(), 1);
        server.finish();
    }
}

#[tokio::test]
async fn removal_handoff_rejects_an_invalid_start() {
    let server = StandIn::new(vec![]);
    let client = server.client();
    let mut started = start(&server.base, MACHINE_ID, false);
    started.comparison_phrase = "not a comparison phrase".to_owned().into();
    let handoff = Handoff::loopback().unwrap();
    let result = handoff.receive_removal(&client, &started, true).await;
    assert!(matches!(
        result,
        Err(RemovalHandoffError::Stopped(Error::Invalid))
    ));
    assert!(server.requests().is_empty());
    server.finish();
}

fn completion_step(payload: &Value, code: &str, body: Value) -> Step {
    let code = code.to_owned();
    let sealed = sealed_payload(payload);
    Step::new("POST", COMPLETE, body).expect(move |req| {
        assert!(req.bearer().is_none());
        let body = req.body();
        assert!(body["flow_id"] == MACHINE_ID, "wrong completion flow");
        assert!(body["completion_code"] == code, "wrong completion code");
        assert!(body["challenge"] == sealed, "wrong sealed challenge");
        let code_hash = hash(&raw_secret(&code).unwrap());
        let fp = fingerprint(PUBLIC).unwrap();
        let transcript = format!("cortexkit-machine-complete|v1|account.cortexkit.io|{ACCOUNT}|{MACHINE_ID}|{fp}|{code_hash}|{sealed}");
        let bytes = unhex(body["sig_hex"].as_str().unwrap(), 64).unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&bytes).unwrap();
        assert!(key().verifying_key().verify_strict(transcript.as_bytes(), &signature).is_ok(), "invalid completion signature");
    })
}

#[tokio::test]
async fn removal_completion_binds_attestation_claims_and_checks_local_expiry() {
    let now_s = now_ms() / 1000;
    let expires_at_s = now_s + 300;
    for (case, field, wrong) in [
        ("valid", "", Value::Null),
        ("account", "account", json!(OTHER_KEY_ID)),
        ("purpose", "purpose", json!("enrollment")),
        ("operation", "operation", json!("relay_unbind")),
        ("audience", "aud", json!("cortexkit-account")),
        (
            "target account",
            "target",
            json!({"account": MACHINE_ID, "key_id": OTHER_KEY_ID}),
        ),
        (
            "target key",
            "target",
            json!({"account": ACCOUNT, "key_id": MACHINE_ID}),
        ),
        (
            "extra target member",
            "target",
            json!({"account": ACCOUNT, "key_id": OTHER_KEY_ID, "extra": null}),
        ),
        ("target array", "target", json!([ACCOUNT, OTHER_KEY_ID])),
        ("non-numeric expiry", "exp", json!(expires_at_s.to_string())),
        ("expired", "exp", json!(now_s.saturating_sub(1))),
    ] {
        let code = random_secret();
        let payload = challenge_payload(&code);
        let mut claims = json!({
            "account": ACCOUNT,
            "purpose": "step_up",
            "operation": "machine_revoke_other",
            "aud": "cortexkit-account:step-up:machine_revoke_other",
            "target": {"account": ACCOUNT, "key_id": OTHER_KEY_ID},
            "exp": expires_at_s,
        });
        if !field.is_empty() {
            claims[field] = wrong;
        }
        // Only the service verifies the JWT signature. These are local claim stand-ins.
        let value = format!("e30.{}.eA", URL_SAFE_NO_PAD.encode(claims.to_string()));
        let server = StandIn::new(vec![
            challenge_step(&payload, &code),
            completion_step(&payload, &code, json!({"attestation": value})),
        ]);
        let client = server.client();
        let started = start(&server.base, MACHINE_ID, false);
        let handback = code_handback(&client, &started, &code).await;
        let signer = CountSigner(Cell::new(0));
        let result = complete_removal(&client, &signer, handback, ACCOUNT, OTHER_KEY_ID).await;
        assert_eq!(
            signer.0.get(),
            1,
            "wrong number of completion signatures: {case}"
        );
        assert_eq!(server.requests().len(), 2);
        match case {
            "valid" => {
                let result = result.unwrap();
                assert!(
                    result.header_value() == value,
                    "attestation header value changed"
                );
                assert_eq!(result.expires_at_s(), expires_at_s);
            }
            "expired" => {
                assert!(matches!(result, Err(RemovalCompletionError::Expired)));
                assert_eq!(result.err().unwrap().to_string(), "By this computer's clock, the confirmation is already too old. Check the date and time on this computer, then run the command again. Nothing was removed.");
            }
            _ => assert!(
                matches!(result, Err(RemovalCompletionError::Failed(Error::Invalid))),
                "accepted {case}"
            ),
        }
        server.finish();
    }
}

#[cfg(feature = "test-seam")]
#[test]
#[ignore = "subprocess for isolated terminal input and output"]
fn removal_paste_child() {
    let mode = std::env::var("CK_TEST_REMOVAL_PASTE").unwrap();
    if mode == "broken" {
        // Let the parent close the pipe after libtest has started the test.
        std::io::stdin().read_exact(&mut [0]).unwrap();
    }
    let base = "http://127.0.0.1:6789";
    let client = AccountClient::new(base).unwrap();
    let started = start(base, MACHINE_ID, true);
    let handoff = Handoff::new(!cfg!(target_os = "linux")).unwrap();
    assert!(
        handoff.listener.is_none(),
        "a Linux session without a display must use paste"
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let result = runtime.block_on(handoff.receive_removal(&client, &started, mode != "broken"));
    match mode.as_str() {
        "broken" => {
            if matches!(result, Err(RemovalHandoffError::Output(_))) {
                eprintln!("required output failed");
                std::process::exit(0);
            }
            std::process::exit(1);
        }
        "retry" => assert!(result.is_ok(), "valid code after retry was refused"),
        "stop" => {
            assert!(matches!(
                result,
                Err(RemovalHandoffError::Stopped(Error::Flow(
                    cortexkit_account_cli::flow::FlowError::NoCompletionCode
                )))
            ));
            assert_eq!(
                result.err().unwrap().to_string(),
                "Sign-in stopped. No completion code was sent. Nothing was removed."
            );
        }
        _ => panic!("unknown paste test mode"),
    }
}

#[cfg(feature = "test-seam")]
fn paste_child(mode: &str, browser_log: &std::path::Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--ignored",
            "--exact",
            "removal_step_up::removal_paste_child",
            "--nocapture",
        ])
        .env("CK_TEST_REMOVAL_PASTE", mode)
        .env("CK_ACCOUNT_TEST_BROWSER_LOG", browser_log)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

#[cfg(feature = "test-seam")]
#[test]
fn removal_paste_keeps_the_hint_retries_bad_codes_and_stops_on_blank_or_eof() {
    let dir = tempfile::tempdir().unwrap();
    let browser_log = dir.path().join("browser");
    let retry = format!("not-a-full-code\n{}\n", random_secret());
    for (mode, input) in [("stop", "\n"), ("stop", ""), ("retry", retry.as_str())] {
        let mut child = paste_child(mode, &browser_log).spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(result.status.success(), "paste child failed: {mode}");
        let text = std::str::from_utf8(&result.stdout).unwrap();
        assert!(text.contains(
            "an error instead of a completion code, this command still waits: press Ctrl-C here"
        ));
        assert!(
            text.contains("Paste the full completion code, or press Enter to stop.")
                == (mode == "retry")
        );
    }
    assert!(!browser_log.exists());
}

#[cfg(feature = "test-seam")]
#[test]
fn removal_handoff_closed_stdout_stops_before_opening_the_browser() {
    let dir = tempfile::tempdir().unwrap();
    let browser_log = dir.path().join("browser");
    let mut child = paste_child("broken", &browser_log).spawn().unwrap();
    // Rust's test harness prints its heading before invoking the child test. Read
    // that heading before taking stdout away from the test itself.
    let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    while std::io::BufRead::read_line(&mut output, &mut line).unwrap() != 0 {
        if line.contains("running 1 test") {
            break;
        }
        line.clear();
    }
    assert!(line.contains("running 1 test"));
    drop(output);
    child.stdin.take().unwrap().write_all(b"x").unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    assert_eq!(
        std::str::from_utf8(&result.stderr).unwrap().trim(),
        "required output failed"
    );
    assert!(!browser_log.exists());
}
