// The native Windows vault fixture is built only with the opt-in test seam.
#![cfg(any(unix, all(windows, feature = "test-seam")))]
mod support;
// Login's terminal questions need the test build's terminal and browser stand-ins.
#[cfg(feature = "test-seam")]
#[path = "machine/login_choice.rs"]
mod login_choice;
#[path = "machine/removal_step_up.rs"]
mod removal_step_up;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_account_cli::{
    approval::KeyResult,
    client::{AccountClient, ClientError},
    machine::*,
    machine_identity::{Confirmation, Confirmer},
    machine_listener::{callback, Loopback},
    machine_signer::{parse_signature, MachineSigner, Signature, StepUpSigner, VaultSigner},
};
use ed25519_dalek::Signer;
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
    thread,
    time::Duration,
};
use support::*;

struct TestSigner;

struct Accept;
impl Confirmer for Accept {
    fn interactive(&self) -> bool {
        true
    }
    fn show(&self, _: &str) -> Result<(), Error> {
        Ok(())
    }
    fn prompt(&self, _: &str) -> Result<String, Error> {
        Ok("y".into())
    }
}
fn unproven(code: &str) -> HandBack {
    HandBack::unproven(code.to_owned().into())
}
fn accepting() -> Confirmation<'static, Accept> {
    Confirmation {
        confirmer: &Accept,
        expected_account: None,
        previous_account: None,
        expected_method: None,
        connected_devices_account: None,
        recorded_account: None,
        for_app: false,
        shared_permissions: None,
    }
}
impl MachineSigner for TestSigner {
    fn public_key(&self) -> Result<String, Error> {
        Ok(PUBLIC.into())
    }
    fn sign(&self, payload: &[u8]) -> Result<Signature, Error> {
        Ok(serde_json::from_value(sign_json(payload)).unwrap())
    }
}

struct Server {
    base: String,
    task: thread::JoinHandle<()>,
    guarded: bool,
    /// Every request the stand-in answered, as raw HTTP text, in arrival order.
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}
impl Server {
    fn new(steps: Vec<Value>) -> Self {
        Self::with_guard(steps, false)
    }
    fn new_guarded(steps: Vec<Value>) -> Self {
        Self::with_guard(steps, true)
    }
    fn with_guard(steps: Vec<Value>, guarded: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let origin = base.clone();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = requests.clone();
        let task = thread::spawn(move || {
            let mut channel_public = None;
            let mut channel_challenge = None;
            for mut step in steps {
                let (mut stream, _) = listener.accept().unwrap();
                let request = read_http(&mut stream);
                // `finish` sends this marker once the CLI has exited. Seeing it here means
                // the CLI stopped before a recorded request, which must fail the test, not
                // leave this thread waiting for a connection that never comes.
                if request.starts_with("POST /__stop HTTP/1.1\r\n") {
                    panic!(
                        "the CLI exited before sending the recorded {} {} request",
                        s(&step["request"], "method"),
                        s(&step["request"], "path")
                    );
                }
                seen.lock().unwrap().push(request.clone());
                if step["memory_channel"] == true {
                    let actual: Value =
                        serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
                    let mut expected = body(&step, "request");
                    match s(&step["request"], "path") {
                        "/v1/machine/step-up/start" => {
                            let public = s(&actual, "ed25519_pubkey_hex").to_owned();
                            expected["ed25519_pubkey_hex"] = json!(public);
                            channel_public = Some(public);
                        }
                        "/v1/machine/complete" => {
                            let public = channel_public.as_deref().unwrap();
                            let challenge = channel_challenge.as_deref().unwrap();
                            let transcript = format!("cortexkit-machine-complete|v1|account.cortexkit.io|{ACCOUNT}|{}|{}|{}|{challenge}", s(&actual,"flow_id"), fingerprint(public).unwrap(), hash(&raw_secret(s(&actual,"completion_code")).unwrap()));
                            let key: [u8; 32] = unhex(public, 32).unwrap().try_into().unwrap();
                            let signature = ed25519_dalek::Signature::from_slice(
                                &unhex(s(&actual, "sig_hex"), 64).unwrap(),
                            )
                            .unwrap();
                            ed25519_dalek::VerifyingKey::from_bytes(&key)
                                .unwrap()
                                .verify_strict(transcript.as_bytes(), &signature)
                                .unwrap();
                            expected["challenge"] = json!(challenge);
                            expected["sig_hex"] = actual["sig_hex"].clone();
                        }
                        "/v1/machine/complete/challenge" => {}
                        other => panic!("unexpected channel endpoint {other}"),
                    }
                    step["request"]["body"] = json!(expected.to_string());
                }
                let line = request.lines().next().unwrap();
                assert_eq!(
                    line,
                    format!(
                        "{} {} HTTP/1.1",
                        step["request"]["method"].as_str().unwrap(),
                        step["request"]["path"].as_str().unwrap()
                    )
                );
                let lower = request.to_lowercase();
                for (name, value) in step["request"]["headers"].as_object().unwrap() {
                    assert!(
                        request
                            .lines()
                            .filter_map(|line| line.split_once(':'))
                            .any(|(key, actual)| key.eq_ignore_ascii_case(name)
                                && actual.trim() == value.as_str().unwrap()),
                        "missing header {name}"
                    );
                }
                let actual = request.split_once("\r\n\r\n").unwrap().1;
                let expected = step["request"]["body"].as_str().unwrap();
                if expected.is_empty() {
                    assert!(actual.is_empty());
                    assert!(!lower.contains("content-type:"));
                } else {
                    assert_eq!(
                        serde_json::from_str::<Value>(actual).unwrap(),
                        serde_json::from_str::<Value>(expected).unwrap()
                    );
                }
                if step["reply"]["lost"] == true {
                    continue;
                }
                let mut response = step["reply"]["body"].as_str().unwrap().to_owned();
                if step["memory_channel"] == true
                    && step["request"]["path"] == "/v1/machine/complete/challenge"
                {
                    let mut reply = body(&step, "reply");
                    let sealed = s(&reply, "challenge");
                    let mut payload: Value = serde_json::from_slice(
                        &URL_SAFE_NO_PAD
                            .decode(sealed.split('.').next().unwrap())
                            .unwrap(),
                    )
                    .unwrap();
                    payload["key_fingerprint"] =
                        json!(fingerprint(channel_public.as_deref().unwrap()).unwrap());
                    if let Some(method) = step["confirmation_method"].as_str() {
                        payload["signed_in_as"]["method"] = json!(method);
                        if method != "github" {
                            payload["signed_in_as"]["github_login"] = Value::Null;
                        }
                    }
                    // The fake issuer's opaque challenge binds the key supplied at start.
                    // Completion must sign this exact issued string with that key.
                    let challenge = format!(
                        "{}.{}",
                        URL_SAFE_NO_PAD.encode(payload.to_string()),
                        URL_SAFE_NO_PAD.encode([42; 32])
                    );
                    reply["challenge"] = json!(challenge);
                    channel_challenge = Some(challenge);
                    response = reply.to_string();
                }
                if step["request"]["path"]
                    .as_str()
                    .unwrap()
                    .ends_with("/start")
                {
                    response = response.replace(
                        "https://account.cortexkit.io/v1/machine/enroll?",
                        &format!("{origin}/v1/machine/enroll?"),
                    );
                }
                if step["request"]["path"] == "/v1/login/passkey/prepare" {
                    response = response.replace(
                        "https://account.cortexkit.io/login/passkey",
                        &format!("{origin}/login/passkey"),
                    );
                }
                reply(
                    &mut stream,
                    step["reply"]["status"].as_u64().unwrap() as u16,
                    &response,
                );
            }
            // Keep answering unexpected requests until the test explicitly finishes.
            // A closed stand-in would hide a forbidden completion attempt as a
            // transport failure instead of recording that the request was made.
            if guarded {
                loop {
                    let (mut stream, _) = listener.accept().unwrap();
                    let request = read_http(&mut stream);
                    if request.starts_with("POST /__stop HTTP/1.1\r\n") {
                        break;
                    }
                    seen.lock().unwrap().push(request);
                    reply(&mut stream, 500, "{}");
                }
            }
        });
        Self {
            base,
            task,
            guarded,
            requests,
        }
    }
    fn client(&self) -> AccountClient {
        AccountClient::new(&self.base).unwrap()
    }
    /// The bodies of the answered requests whose request line is `line`.
    fn bodies(&self, line: &str) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.lines().next() == Some(line))
            .map(|request| request.split_once("\r\n\r\n").unwrap().1.to_owned())
            .collect()
    }
    /// Call only after the CLI has exited. A guarded stand-in stops on the marker; an
    /// unguarded one has usually closed its listener already, so a refused connection
    /// is expected. If either is still waiting for a recorded step, the marker arrives
    /// as that step and the stand-in thread panics with the request it never got.
    fn finish(self) {
        if let Ok(mut stream) = TcpStream::connect(self.base.strip_prefix("http://").unwrap()) {
            let _ = stream.write_all(b"POST /__stop HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
        } else {
            assert!(
                !self.guarded,
                "a guarded stand-in keeps listening until finish"
            );
        }
        self.task.join().unwrap();
    }
}
fn dir() -> tempfile::TempDir {
    platform::tempdir()
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}

fn sealed_payload(payload: &Value) -> String {
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(payload.to_string()),
        URL_SAFE_NO_PAD.encode([42; 32])
    )
}

fn malformed_completion_identities() -> Vec<(String, Value)> {
    let github = vectors()["completion_challenges"][0]["payload"].clone();
    let r6 = r6_vectors();
    let email = r6["completion_challenges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["payload"]["signed_in_as"]["method"] == "email")
        .unwrap()["payload"]
        .clone();
    let passkey = r6["completion_challenges"][0]["payload"].clone();
    let mut cases = Vec::new();
    let mut absent = github.clone();
    absent.as_object_mut().unwrap().remove("signed_in_as");
    cases.push(("absent identity".into(), absent));
    for value in [Value::Null, json!("github"), json!([])] {
        let mut payload = github.clone();
        payload["signed_in_as"] = value;
        cases.push(("wrong identity type".into(), payload));
    }
    let mut unknown = github.clone();
    unknown["signed_in_as"]["display_name"] = json!("Trusted owner");
    cases.push(("unknown member".into(), unknown));
    for field in ["email", "github_login", "method"] {
        let mut payload = github.clone();
        payload["signed_in_as"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        cases.push((format!("missing {field}"), payload));
    }
    for method in [json!("google"), json!("GitHub"), Value::Null, json!(1)] {
        let mut payload = github.clone();
        payload["signed_in_as"]["method"] = method;
        cases.push(("unknown or mistyped method".into(), payload));
    }
    for login in [
        Value::Null,
        json!(1),
        json!(""),
        json!("a".repeat(40)),
        json!("-owner"),
        json!("owner-"),
        json!("own--er"),
        json!("own_er"),
        json!("öwner"),
        json!("own\ner"),
    ] {
        let mut payload = github.clone();
        payload["signed_in_as"]["github_login"] = login;
        cases.push(("invalid GitHub login".into(), payload));
    }
    for value in [json!("owner@example.com"), json!(1)] {
        let mut payload = github.clone();
        payload["signed_in_as"]["email"] = value;
        cases.push(("GitHub email must be null".into(), payload));
    }
    for address in [
        Value::Null,
        json!(1),
        json!(""),
        json!("owner"),
        json!("@example.com"),
        json!("owner@"),
        json!("owner@@example.com"),
        json!(format!("{}@b", "a".repeat(253))),
        json!(format!("{}@b", "é".repeat(127))),
    ] {
        let mut payload = email.clone();
        payload["signed_in_as"]["email"] = address;
        cases.push(("invalid email".into(), payload));
    }
    let mut email_login = email;
    email_login["signed_in_as"]["github_login"] = json!("owner");
    cases.push(("email GitHub login must be null".into(), email_login));
    for field in ["email", "github_login"] {
        let mut payload = passkey.clone();
        payload["signed_in_as"][field] = json!("owner");
        cases.push((format!("passkey {field} must be null"), payload));
    }
    cases
}

#[test]
fn completion_identity_refusals_are_enforced_by_the_transcript() {
    let mut accepted = Vec::new();
    for (name, payload) in malformed_completion_identities() {
        // Bind the real flow and code to the locally malformed payload, so a different
        // proof binding cannot accidentally make an identity-refusal test pass.
        let mut payload = payload;
        let request = body(&observation("enrollment:complete"), "request");
        payload["flow_id"] = request["flow_id"].clone();
        payload["completion_code_hash"] =
            json!(hash(&raw_secret(s(&request, "completion_code")).unwrap()));
        let result = complete_transcript(
            s(&request, "flow_id"),
            PUBLIC,
            s(&request, "completion_code"),
            &sealed_payload(&payload),
        );
        if result.is_ok() {
            accepted.push(name);
        }
    }
    assert!(
        accepted.is_empty(),
        "signed malformed identities: {accepted:?}"
    );
}

#[test]
fn a_new_login_without_a_terminal_or_an_account_starts_and_signs_nothing() {
    let server = Server::new_guarded(vec![]);
    let dir = dir();
    let auth = fake_vault(dir.path(), false);
    let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            &server.base,
            "--no-browser",
            "login",
            "--paste",
        ])
        .env("CK_ACCOUNT_TEST_SYSTEM_NAME", "Vector workstation")
        .env("CK_AUTH_BIN", auth)
        .env(platform::STATE_ENV, dir.path().join("state"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    // Without this file the vault never signed anything.
    assert!(!dir.path().join("signed-messages.jsonl").exists());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--account"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("http"), "a link was shown: {stdout}");
    assert!(server.requests.lock().unwrap().is_empty());
    assert!(!dir
        .path()
        .join("state/cortexkit/account/machine.json")
        .exists());
    server.finish();
}

#[test]
fn completion_challenge_vectors_display_the_exact_signed_in_identity() {
    let mut counts = [0; 8];
    for corpus in [vectors(), r6_vectors()] {
        for vector in corpus["completion_challenges"].as_array().unwrap() {
            let identity = completion_identity(s(vector, "sealed")).unwrap();
            let signed_in_as = &vector["payload"]["signed_in_as"];
            let (index, expected) = match s(signed_in_as, "method") {
                "github" => (0, "This sign-in used GitHub as @Vector-Owner."),
                "email" => (1, "This sign-in used the email address r6@example.test."),
                "passkey" => (
                    2,
                    "This sign-in used a passkey (account 01K00000000000000000000090).",
                ),
                // Apple's address is recorded only when Apple marked it verified, so the
                // service sends a plain address, a private-relay address, or null.
                "apple" => match signed_in_as["email"].as_str() {
                    Some("r6@example.test") => (3, "This sign-in used Apple as r6@example.test."),
                    Some("r6@privaterelay.appleid.com") => (
                        4,
                        "This sign-in used Apple as r6@privaterelay.appleid.com (Apple private relay address).",
                    ),
                    None => (
                        5,
                        "This sign-in used Apple (account 01K00000000000000000000090).",
                    ),
                    Some(other) => panic!("unexpected Apple fixture address: {other}"),
                },
                "google" => match signed_in_as["email"].as_str() {
                    Some("r6@example.test") => (6, "This sign-in used Google as r6@example.test."),
                    None => (
                        7,
                        "This sign-in used Google (account 01K00000000000000000000090).",
                    ),
                    Some(other) => panic!("unexpected Google fixture address: {other}"),
                },
                other => panic!("unexpected fixture method: {other}"),
            };
            counts[index] += 1;
            assert_eq!(identity.display_line(), expected, "{}", vector["name"]);
            assert_eq!(identity.account, vector["payload"]["account"]);
        }
    }
    assert_eq!(counts, [4, 4, 4, 4, 1, 1, 4, 1]);
}

#[test]
fn completion_identity_accepts_boundaries_and_strips_terminal_controls() {
    let mut payload = vectors()["completion_challenges"][0]["payload"].clone();
    for login in ["a".into(), "a".repeat(39), "a-9".into()] {
        payload["signed_in_as"]["github_login"] = json!(login);
        assert!(completion_identity(&sealed_payload(&payload)).is_ok());
    }
    for email in [
        format!("{}@b", "a".repeat(252)),
        format!("{}@b", "é".repeat(126)),
    ] {
        payload["signed_in_as"] = json!({"method":"email","email":email,"github_login":null});
        assert!(completion_identity(&sealed_payload(&payload)).is_ok());
    }
    payload["signed_in_as"]["email"] = json!("owner\n\u{1b}[2J\u{202e}@example.test");
    assert_eq!(
        completion_identity(&sealed_payload(&payload))
            .unwrap()
            .display_line(),
        "This sign-in used the email address owner[2J@example.test."
    );
}

#[test]
fn apple_completion_identities_display_verified_optional_email() {
    for (email, expected) in [
        (
            json!("Owner@Example.test"),
            "This sign-in used Apple as Owner@Example.test.",
        ),
        (
            json!("x@privaterelay.appleid.com"),
            "This sign-in used Apple as x@privaterelay.appleid.com (Apple private relay address).",
        ),
        (
            json!("x@PRIVATERELAY.APPLEID.COM"),
            "This sign-in used Apple as x@PRIVATERELAY.APPLEID.COM (Apple private relay address).",
        ),
        (
            Value::Null,
            "This sign-in used Apple (account 01K00000000000000000000080).",
        ),
        (
            json!("owner\n\u{1b}[2J\u{202e}@example.test"),
            "This sign-in used Apple as owner[2J@example.test.",
        ),
        (
            json!("x@notprivaterelay.appleid.com"),
            "This sign-in used Apple as x@notprivaterelay.appleid.com.",
        ),
    ] {
        let mut payload = vectors()["completion_challenges"][0]["payload"].clone();
        payload["account"] = json!(ACCOUNT);
        payload["signed_in_as"] = json!({"method":"apple", "email":email, "github_login":null});
        let identity = completion_identity(&sealed_payload(&payload)).unwrap();
        assert_eq!(identity.account, ACCOUNT);
        assert_eq!(identity.display_line(), expected);
    }
}

#[test]
fn apple_completion_identity_requires_null_login_and_valid_optional_email() {
    let mut valid = vectors()["completion_challenges"][0]["payload"].clone();
    valid["account"] = json!(ACCOUNT);
    valid["signed_in_as"] =
        json!({"method":"apple", "email":"owner@example.test", "github_login":null});
    assert!(completion_identity(&sealed_payload(&valid)).is_ok());
    for (field, value) in [
        ("github_login", json!("owner")),
        ("github_login", json!(1)),
        ("email", json!("owner")),
        ("email", json!("owner@@example.test")),
        ("email", json!(format!("{}@b", "a".repeat(253)))),
        ("email", json!(format!("{}@b", "é".repeat(127)))),
        ("email", json!(1)),
        ("email", json!("@example.test")),
        ("email", json!("owner@")),
        ("display_name", json!("Trusted owner")),
    ] {
        let mut payload = valid.clone();
        payload["signed_in_as"][field] = value;
        assert!(
            matches!(
                completion_identity(&sealed_payload(&payload)),
                Err(Error::InvalidIdentity)
            ),
            "accepted malformed Apple identity: {payload}"
        );
    }
    for email in [
        format!("{}@b", "a".repeat(252)),
        format!("{}@b", "é".repeat(126)),
    ] {
        let mut payload = valid.clone();
        payload["signed_in_as"]["email"] = json!(email);
        assert!(completion_identity(&sealed_payload(&payload)).is_ok());
    }
}

#[test]
fn google_completion_identity_rejects_bad_fields_and_sanitizes_the_display() {
    let name = "r6:google:machine_enroll:challenge";
    let corpus = r6_vectors();
    let recorded = corpus["completion_challenges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["name"] == name)
        .unwrap();
    assert!(completion_identity(s(recorded, "sealed")).is_ok());

    // The issuer's recordings contain only valid identities, so edit the payload
    // to check the decoder's bad fields and terminal control handling.
    let mut payload = recorded["payload"].clone();
    for (field, invalid) in [("github_login", "owner"), ("email", "owner@@example.test")] {
        payload["signed_in_as"][field] = json!(invalid);
        assert!(matches!(
            completion_identity(&sealed_payload(&payload)),
            Err(Error::InvalidIdentity)
        ));
        payload["signed_in_as"][field] = recorded["payload"]["signed_in_as"][field].clone();
    }
    payload["signed_in_as"]["email"] = json!("Owner\n\u{1b}[2J\u{202e}@Workspace.test");
    assert_eq!(
        completion_identity(&sealed_payload(&payload))
            .unwrap()
            .display_line(),
        "This sign-in used Google as Owner[2J@Workspace.test."
    );
}

type Events = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

struct RecordingConfirmer {
    interactive: bool,
    answer: &'static str,
    events: Events,
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}
impl Confirmer for RecordingConfirmer {
    fn interactive(&self) -> bool {
        self.interactive
    }
    fn show(&self, line: &str) -> Result<(), Error> {
        assert_eq!(
            self.requests.lock().unwrap().len(),
            1,
            "only the challenge may precede consent"
        );
        self.events.lock().unwrap().push(line.into());
        Ok(())
    }
    fn prompt(&self, question: &str) -> Result<String, Error> {
        self.events.lock().unwrap().push(question.into());
        Ok(self.answer.into())
    }
}
struct RecordingSigner(Events);
impl MachineSigner for RecordingSigner {
    fn public_key(&self) -> Result<String, Error> {
        TestSigner.public_key()
    }
    fn sign(&self, payload: &[u8]) -> Result<Signature, Error> {
        self.0.lock().unwrap().push(format!(
            "{}|",
            String::from_utf8_lossy(payload).split('|').next().unwrap()
        ));
        TestSigner.sign(payload)
    }
}

fn assert_no_enrollment_proofs(events: &Events) {
    let events = events.lock().unwrap();
    assert!(
        !events
            .iter()
            .any(|message| message.starts_with("cortexkit-machine-complete|")
                || message.starts_with("cortexkit-machine-enroll|")),
        "signed proof prefixes: {events:?}"
    );
}

fn completion_steps(mut payload: Value) -> Vec<Value> {
    let mut challenge = observation("enrollment:challenge");
    let mut complete = observation("enrollment:complete");
    let request = body(&complete, "request");
    payload["flow_id"] = request["flow_id"].clone();
    payload["completion_code_hash"] =
        json!(hash(&raw_secret(s(&request, "completion_code")).unwrap()));
    let sealed = sealed_payload(&payload);
    let mut challenge_reply = body(&challenge, "reply");
    challenge_reply["challenge"] = json!(sealed);
    challenge["reply"]["body"] = json!(challenge_reply.to_string());
    let mut request = request;
    request["challenge"] = json!(sealed);
    let transcript = format!(
        "cortexkit-machine-complete|v1|account.cortexkit.io|{}|{}|{}|{}|{}",
        s(&payload, "account"),
        s(&request, "flow_id"),
        fingerprint(PUBLIC).unwrap(),
        s(&payload, "completion_code_hash"),
        sealed
    );
    request["sig_hex"] = json!(hex(&key().sign(transcript.as_bytes()).to_bytes()));
    complete["request"]["body"] = json!(request.to_string());
    vec![challenge, complete, observation("enroll:accepted")]
}

#[tokio::test]
async fn google_completion_matches_only_the_account_id_or_verified_email() {
    let email = recorded_account("google");
    let account = recorded_account("google:unverified-email");
    for (recording, expected, mismatch_actual) in [
        ("google", "R6@EXAMPLE.TEST", None),
        ("google", account, None),
        ("google", "other@example.test", Some(email)),
        ("google:unverified-email", account, None),
        ("google:unverified-email", email, Some(account)),
    ] {
        let challenge = method_enrollment(recording, "challenge");
        let request = body(&challenge, "request");
        let mut steps = vec![challenge];
        if mismatch_actual.is_none() {
            steps.push(method_enrollment(recording, "complete"));
        }
        let server = Server::new_guarded(steps);
        let dir = platform::tempdir();
        let result = complete_enrollment(
            &server.client(),
            &TestSigner,
            PUBLIC,
            s(&request, "flow_id"),
            &unproven(s(&request, "completion_code")),
            &dir.path().join("machine.json"),
            &Confirmation {
                expected_account: Some(expected),
                expected_method: Some(cortexkit_account_cli::flow::LoginMethod::Google),
                ..accepting()
            },
        )
        .await;
        if let Some(actual) = mismatch_actual {
            assert!(
                matches!(result, Err(Error::AccountMismatch { expected: got, actual: seen }) if got == expected && seen == actual)
            );
            assert_eq!(server.requests.lock().unwrap().len(), 1);
        } else {
            result.unwrap();
        }
        server.finish();
    }
}

#[tokio::test]
async fn google_step_up_completions_match_the_recorded_requests_and_attestations() {
    for operation in [
        "machine_revoke_other",
        "relay_credential_revoke_other",
        "relay_installation_unbind",
    ] {
        let name = format!("r6:google:{operation}");
        let challenge = r6_observation(&format!("{name}:challenge"));
        let completion = r6_observation(&format!("{name}:complete"));
        let request = body(&challenge, "request");
        let reply = body(&completion, "reply");
        let server = Server::new(vec![challenge, completion]);
        let completed = complete(
            &server.client(),
            &TestSigner,
            PUBLIC,
            s(&request, "flow_id"),
            s(&request, "completion_code"),
            recorded_account("google:unverified-email"),
        )
        .await
        .unwrap_or_else(|error| panic!("{operation}: {error}"));
        server.finish();
        assert_eq!(completed.authorization.as_str(), s(&reply, "jwt"));
        assert_eq!(completed.attestation.as_str(), s(&reply, "attestation"));
        let claims = jwt_claims(&completed.attestation).unwrap();
        assert_eq!(claims["purpose"], "step_up");
        assert_eq!(claims["operation"], operation);
    }
}

#[tokio::test]
async fn completion_confirmation_precedes_signing_and_persistence() {
    let identities = [
        (
            json!({"method":"github","email":null,"github_login":"Vector-Owner"}),
            "@vEcToR-oWnEr",
            "This sign-in used GitHub as @Vector-Owner.",
        ),
        (
            json!({"method":"email","email":"Owner@Example.test","github_login":null}),
            "owner@example.TEST",
            "This sign-in used the email address Owner@Example.test.",
        ),
        (
            json!({"method":"passkey","email":null,"github_login":null}),
            ACCOUNT,
            "This sign-in used a passkey (account 01K00000000000000000000080).",
        ),
        (
            json!({"method":"apple","email":"Owner@Example.test","github_login":null}),
            "owner@example.TEST",
            "This sign-in used Apple as Owner@Example.test.",
        ),
        (
            json!({"method":"apple","email":null,"github_login":null}),
            ACCOUNT,
            "This sign-in used Apple (account 01K00000000000000000000080).",
        ),
    ];
    for (signed_in_as, matching, line) in identities {
        for (interactive, answer, pin, proceeds, asks) in [
            (true, "y", None, true, true),
            (true, "N", None, false, true),
            (true, "", None, false, true),
            (true, "anything", None, false, true),
            (false, "y", None, false, false),
            (false, "", Some(matching), true, false),
            (true, "", Some(matching), true, false),
            (false, "y", Some("unexpected"), false, false),
            (true, "y", Some("unexpected"), false, false),
        ] {
            let mut payload = vectors()["completion_challenges"][0]["payload"].clone();
            payload["signed_in_as"] = signed_in_as.clone();
            let mut steps = completion_steps(payload);
            if !proceeds {
                steps.truncate(1);
            }
            let server = Server::new_guarded(steps);
            let dir = dir();
            let paths = Paths {
                machine: dir.path().join("machine.json"),
                enrollment: dir.path().join("enrollment.json"),
            };
            let events = Events::default();
            let confirmer = RecordingConfirmer {
                interactive,
                answer,
                events: events.clone(),
                requests: server.requests.clone(),
            };
            let confirmation = Confirmation {
                confirmer: &confirmer,
                expected_account: pin,
                previous_account: Some("01K00000000000000000000090"),
                expected_method: None,
                connected_devices_account: None,
                recorded_account: None,
                for_app: false,
                shared_permissions: None,
            };
            let start: Start =
                serde_json::from_value(body(&observation("enrollment:start"), "reply")).unwrap();
            let request = body(&observation("enrollment:complete"), "request");
            let result = enroll(
                &server.client(),
                &RecordingSigner(events.clone()),
                PUBLIC,
                "Vector workstation",
                &start,
                &unproven(s(&request, "completion_code")),
                &paths,
                &confirmation,
            )
            .await;
            assert_eq!(
                result.is_ok(),
                proceeds,
                "{signed_in_as} pin={pin:?}: {:?}",
                result.as_ref().err()
            );
            let mut expected = vec![
                line.to_owned(),
                "This computer was previously in account 01K00000000000000000000090.".into(),
            ];
            if asks {
                expected.push("Join this computer to this account? [y/N] ".into());
            }
            if proceeds {
                expected.extend([
                    "cortexkit-machine-complete|".into(),
                    "cortexkit-machine-enroll|".into(),
                ]);
                assert!(matches!(result, Ok(EnrollmentOutcome::Active(_))));
                assert_eq!(Machine::load(&paths.machine).unwrap().account, ACCOUNT);
            } else {
                if pin.is_some() {
                    assert!(matches!(result, Err(Error::AccountMismatch { .. })));
                }
                let error = result.err().unwrap().to_string();
                if asks {
                    assert!(error.contains("No computer was joined"));
                    assert!(error.contains("someone else may have opened the link"));
                    assert!(error.contains("ck account login"));
                } else if pin.is_some() {
                    assert!(error.contains("unexpected"));
                    assert!(error.contains(if signed_in_as["method"] == "github" {
                        "Vector-Owner"
                    } else if let Some(email) = signed_in_as["email"].as_str() {
                        email
                    } else {
                        ACCOUNT
                    }));
                } else {
                    assert!(error.contains("--account"));
                }
                assert!(!paths.machine.exists());
                assert!(!paths.enrollment.exists());
            }
            assert_eq!(*events.lock().unwrap(), expected);
            let requests = server
                .requests
                .lock()
                .unwrap()
                .iter()
                .map(|r| r.lines().next().unwrap().to_owned())
                .collect::<Vec<_>>();
            assert_eq!(
                requests,
                if proceeds {
                    vec![
                        "POST /v1/machine/complete/challenge HTTP/1.1",
                        "POST /v1/machine/complete HTTP/1.1",
                        "POST /v1/machine/keys HTTP/1.1",
                    ]
                } else {
                    vec!["POST /v1/machine/complete/challenge HTTP/1.1"]
                }
            );
            server.finish();
        }
    }
}

#[tokio::test]
async fn malformed_completion_identity_never_calls_the_vault() {
    for (name, payload) in malformed_completion_identities() {
        let mut steps = completion_steps(payload);
        steps.truncate(1);
        let server = Server::new_guarded(steps);
        let events = Events::default();
        let request = body(&observation("enrollment:complete"), "request");
        let error = complete(
            &server.client(),
            &RecordingSigner(events.clone()),
            PUBLIC,
            s(&request, "flow_id"),
            s(&request, "completion_code"),
            ACCOUNT,
        )
        .await
        .err()
        .unwrap();
        assert_no_enrollment_proofs(&events);
        assert!(
            error.to_string().contains("signed_in_as"),
            "{name}: {error}"
        );
        assert_eq!(server.requests.lock().unwrap().len(), 1);
        server.finish();
    }
}

#[tokio::test]
async fn step_up_completion_refuses_another_account_before_signing() {
    let mut step = observation("relay_installation_unbind:challenge");
    let mut reply = body(&step, "reply");
    let sealed = s(&reply, "challenge");
    let mut payload: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(sealed.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    payload["account"] = json!("01K00000000000000000000090");
    reply["challenge"] = json!(sealed_payload(&payload));
    step["reply"]["body"] = json!(reply.to_string());
    let server = Server::new_guarded(vec![step]);
    let events = Events::default();
    let request = body(
        &observation("relay_installation_unbind:complete"),
        "request",
    );
    let error = complete(
        &server.client(),
        &RecordingSigner(events.clone()),
        PUBLIC,
        s(&request, "flow_id"),
        s(&request, "completion_code"),
        ACCOUNT,
    )
    .await
    .err()
    .unwrap();
    assert_no_enrollment_proofs(&events);
    assert!(error.to_string().contains(ACCOUNT));
    assert!(error.to_string().contains("01K00000000000000000000090"));
    assert_eq!(server.requests.lock().unwrap().len(), 1);
    server.finish();
}

#[test]
fn vendored_machine_files_match_independent_sha256_pins() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/machine-key");
    let source = fs::read_to_string(root.join("SOURCE")).unwrap();
    for (file, digest) in [
        (
            "refusals.json",
            "e970d1dfe66614182121c95d13d39956a5b50894c486eea6d5284cb421cd57ad",
        ),
        (
            "README.md",
            "4b7d1580fd22ead5e98c32044adef1ec474def65a53984a82e172640ab9c188c",
        ),
        (
            "vectors.json",
            "3b8b39680ef1e29f81b515f9a3703c6685c454e46c5ce98196b3bc026f57f0c9",
        ),
        (
            "r6-methods.json",
            "deeadd3ede27222367221f21215040fe6862ce45696ea7a70dfe35c1a27d58f4",
        ),
        (
            "machine-key-contract.md",
            "2a2a1a7c58ada69eda6aea1578a939392ba8ac08704c5434e6152c4b3a0b9254",
        ),
    ] {
        assert!(source.contains(&format!("{file} {digest}")));
        assert_eq!(hash(&fs::read(root.join(file)).unwrap()), digest, "{file}");
    }
    assert!(source
        .starts_with("Recorded account service replies, vectors and contract documentation.\n"));
    assert_eq!(r6_vectors()["observations"].as_array().unwrap().len(), 196);
}

#[test]
fn every_transcript_and_signature_matches_real_route_vectors() {
    let vectors = vectors();
    let proofs = vectors["proofs"].as_array().unwrap();
    assert_eq!(proofs.len(), 10);
    for proof in proofs {
        let name = s(proof, "name");
        // The server also issues worker tokens for `cortexkit-runners`, an audience this
        // CLI never mints. Its builder must refuse that audience, not sign it.
        if name == "worker:cortexkit-runners" {
            let b = body(&observation(&format!("{name}:accepted")), "request");
            assert!(
                worker_transcript(ACCOUNT, s(&b, "key_id"), s(&b, "challenge"), s(&b, "aud"))
                    .is_err(),
                "the CLI must not build a {name} transcript"
            );
            continue;
        }
        let transcript = match name {
            "enroll" => {
                let b = body(&observation("enroll:accepted"), "request");
                let c = jwt_claims(s(&b, "attestation")).unwrap();
                enroll_transcript(
                    s(&c, "account"),
                    s(&b, "ed25519_pubkey_hex"),
                    s(&c, "jti"),
                    None,
                    s(&b, "label"),
                )
                .unwrap()
            }
            "recover" => {
                let b = body(&observation("recover:accepted-disabled"), "request");
                recover_transcript(&b, s(&b, "challenge")).unwrap()
            }
            "relay-permit" => {
                let b = body(&observation("permit:authorize"), "request");
                permit_transcript(
                    ACCOUNT,
                    s(&b, "key_id"),
                    s(&b, "source"),
                    s(&b, "request_id"),
                    s(&b, "challenge"),
                )
                .unwrap()
            }
            name if name.starts_with("worker:") => {
                let b = body(&observation(&format!("{name}:accepted")), "request");
                worker_transcript(ACCOUNT, s(&b, "key_id"), s(&b, "challenge"), s(&b, "aud"))
                    .unwrap()
            }
            name => {
                let b = body(&observation(name), "request");
                complete_transcript(
                    s(&b, "flow_id"),
                    PUBLIC,
                    s(&b, "completion_code"),
                    s(&b, "challenge"),
                )
                .unwrap()
            }
        };
        assert_eq!(transcript, s(proof, "transcript"), "{name}");
        assert_eq!(
            hex(transcript.as_bytes()),
            s(proof, "transcript_utf8_hex"),
            "{name}"
        );
        assert_eq!(
            hex(&key().sign(transcript.as_bytes()).to_bytes()),
            s(proof, "sig_hex"),
            "{name}"
        );
        key()
            .verifying_key()
            .verify_strict(
                transcript.as_bytes(),
                &ed25519_dalek::Signature::from_slice(&unhex(s(proof, "sig_hex"), 64).unwrap())
                    .unwrap(),
            )
            .unwrap();
    }
}

#[tokio::test]
async fn enrollment_and_recovery_use_exact_vectors_and_save_only_metadata() {
    let server = Server::new(
        [
            "enrollment:challenge",
            "enrollment:complete",
            "enroll:accepted",
        ]
        .map(observation)
        .to_vec(),
    );
    let start: Start =
        serde_json::from_value(body(&observation("enrollment:start"), "reply")).unwrap();
    let code = body(&observation("enrollment:complete"), "request")["completion_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = dir();
    let path = dir.path().join("machine.json");
    let enrollment_path = dir.path().join("enrollment.json");
    let state = enroll(
        &server.client(),
        &TestSigner,
        PUBLIC,
        "Vector workstation",
        &start,
        &unproven(&code),
        &Paths {
            machine: path.clone(),
            enrollment: enrollment_path.clone(),
        },
        &accepting(),
    )
    .await
    .unwrap();
    let EnrollmentOutcome::Active(state) = state else {
        panic!("the first device enrolls active");
    };
    assert_eq!(state.key_id.as_deref(), Some(MACHINE_ID));
    platform::assert_private_file(&path);
    let saved = fs::read_to_string(&path).unwrap();
    for secret in [SEED, code.as_str(), "attestation", "jwt", "signature"] {
        assert!(!saved.contains(secret));
    }
    server.finish();
    let server = Server::new(
        ["recover:challenge-disabled", "recover:accepted-disabled"]
            .map(observation)
            .to_vec(),
    );
    let mut pending = machine();
    pending.key_id = None;
    pending.enrollment_jti = Some(
        jwt_claims(s(
            &body(&observation("enroll:accepted"), "request"),
            "attestation",
        ))
        .unwrap()["jti"]
            .as_str()
            .unwrap()
            .to_owned(),
    );
    pending
        .recover(
            &server.client(),
            &TestSigner,
            &path,
            &dir.path().join("enrollment.json"),
        )
        .await
        .unwrap();
    assert_eq!(pending.key_id.as_deref(), Some(MACHINE_ID));
    server.finish();
}

#[tokio::test]
async fn worker_exchange_both_audiences_and_permit_use_exact_vectors() {
    for aud in [ACCOUNT_AUD, RELAY_AUD] {
        let server = Server::new(
            [
                format!("worker:{aud}:challenge"),
                format!("worker:{aud}:accepted"),
            ]
            .iter()
            .map(|n| observation(n))
            .collect(),
        );
        let jwt = machine()
            .exchange(&server.client(), &TestSigner, aud)
            .await
            .unwrap();
        assert_eq!(
            jwt.as_str(),
            body(&observation(&format!("worker:{aud}:accepted")), "reply")["jwt"]
        );
        server.finish();
    }
    let mut challenge = observation("permit:challenge");
    let mut authorize = observation("permit:authorize");
    let token = body(&observation("worker:cortexkit-account:accepted"), "reply")["jwt"]
        .as_str()
        .unwrap()
        .to_owned();
    for step in [&mut challenge, &mut authorize] {
        step["request"]["headers"]["Authorization"] = json!(format!("Bearer {token}"));
    }
    let server = Server::new(vec![
        observation("worker:cortexkit-account:challenge"),
        observation("worker:cortexkit-account:accepted"),
        challenge,
        authorize,
    ]);
    let result = machine()
        .permit(&server.client(), &TestSigner, "01K00000000000000000000081")
        .await
        .unwrap();
    assert_eq!(
        result.as_str(),
        body(&observation("permit:authorize"), "reply")["permit"]
    );
    server.finish();
}

#[tokio::test]
async fn exact_unbind_step_up_and_generation_race_are_not_retried() {
    let start_vector = observation("relay_installation_unbind:start");
    let body_start = body(&start_vector, "request");
    let human = start_vector["request"]["headers"]["Authorization"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    let server = Server::new(vec![
        start_vector.clone(),
        observation("relay_installation_unbind:challenge"),
        observation("relay_installation_unbind:complete"),
    ]);
    let start = start_step_up(
        &server.client(),
        human,
        PUBLIC,
        &body_start["target"],
        &Handoff { listener: None },
        cortexkit_account_cli::flow::LoginMethod::Github,
    )
    .await
    .unwrap();
    let b = body(
        &observation("relay_installation_unbind:complete"),
        "request",
    );
    // A step-up completion keeps its own unchanged success shape, so the completion is
    // read here for the two credentials it yields.
    let completed = complete(
        &server.client(),
        &TestSigner,
        PUBLIC,
        &start.flow_id,
        s(&b, "completion_code"),
        ACCOUNT,
    )
    .await
    .unwrap();
    let expected = body(&observation("relay_installation_unbind:complete"), "reply");
    assert_eq!(completed.authorization.as_str(), expected["jwt"]);
    assert_eq!(completed.attestation.as_str(), expected["attestation"]);
    server.finish();
    for (status, response) in [
        (200, "{}"),
        (409, r#"{"error":"revocation_fence"}"#),
        (403, r#"{"error":"step_up_required"}"#),
    ] {
        let step = json!({"request":{"method":"DELETE","path":"/v1/relay/github/installations/42","headers":{"Authorization":"Bearer human.account.jwt","CK-Step-Up":completed.attestation.as_str()},"body":""},"reply":{"status":status,"body":response}});
        let server = Server::new(vec![step]);
        let result = redeem_unbind(&server.client(), 42, "human.account.jwt", &completed).await;
        if status == 200 {
            result.unwrap();
        } else if status == 409 {
            assert!(matches!(result, Err(Error::InstallationChanged)));
        } else {
            assert!(result.unwrap_err().to_string().contains("step_up_required"));
        }
        server.finish();
    }
}

#[test]
fn completion_accepts_both_ceremonies_but_rejects_mixed_duplicate_or_unknown_members() {
    use cortexkit_account_cli::machine::Completed;

    for token_member in ["enrollment_authorization", "jwt"] {
        let reply =
            json!({(token_member): "ceremony-token", "attestation": "ceremony-attestation"});
        let completed: Completed = serde_json::from_value(reply).unwrap();
        assert_eq!(completed.authorization.as_str(), "ceremony-token");
        assert_eq!(completed.attestation.as_str(), "ceremony-attestation");
    }
    for reply in [
        r#"{"jwt":"token","enrollment_authorization":"token","attestation":"a"}"#,
        r#"{"jwt":"token","jwt":"token","attestation":"a"}"#,
        r#"{"enrollment_authorization":"token","enrollment_authorization":"token","attestation":"a"}"#,
        r#"{"jwt":"token","attestation":"a","extra":true}"#,
        r#"{"jwt":"token"}"#,
    ] {
        assert!(serde_json::from_str::<Completed>(reply).is_err(), "{reply}");
    }
}

#[tokio::test]
async fn server_refusals_surface_without_login_fallback_or_proof_replay() {
    for name in [
        "switch:false",
        "switch:missing",
        "worker:cortexkit-account:invalid-signature",
        "worker:cortexkit-account:replay",
        "enrollment:completion-replay",
        "recover:replay",
        "permit:replay",
        "worker:human-only-refusal",
        "raw-code:hash:/v1/machine/complete/challenge",
    ] {
        let step = observation(name);
        let request = step["request"].clone();
        let expected = body(&step, "reply")["error"].as_str().unwrap().to_owned();
        let server = Server::new(vec![step]);
        let body = request["body"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|b| serde_json::from_str::<Value>(b).unwrap());
        let bearer = request["headers"]["Authorization"]
            .as_str()
            .and_then(|s| s.strip_prefix("Bearer "));
        let result = server
            .client()
            .machine_request::<Value>(
                reqwest::Method::from_bytes(s(&request, "method").as_bytes()).unwrap(),
                s(&request, "path"),
                body.as_ref(),
                bearer,
                None,
            )
            .await
            .unwrap_err();
        assert!(result.to_string().contains(&expected), "{name}: {result}");
        assert!(!result.to_string().contains("login"));
        server.finish();
    }
}

#[test]
fn canonical_inputs_refuse_instead_of_normalizing() {
    for id in [
        "01k00000000000000000000080",
        "81K00000000000000000000080",
        "01K0000000000000000000008I",
        "x|y",
    ] {
        assert!(ulid(id).is_err());
    }
    for label in ["", "line\nbreak", "a|b", &"a".repeat(65)] {
        assert!(label_hash(label).is_err());
    }
    assert!(unhex(&PUBLIC.to_uppercase(), 32).is_err());
    let code = URL_SAFE_NO_PAD.encode([1; 32]);
    assert!(raw_secret(&format!("{code}=")).is_err());
    let mut noncanonical = code.clone();
    noncanonical.pop();
    noncanonical.push('F');
    assert!(raw_secret(&noncanonical).is_err());
}

#[test]
fn proof_bindings_refuse_changed_flow_code_actor_audience_and_request() {
    let b = body(&observation("enrollment:complete"), "request");
    assert!(complete_transcript(
        MACHINE_ID,
        PUBLIC,
        s(&b, "completion_code"),
        s(&b, "challenge")
    )
    .is_err());
    assert!(complete_transcript(
        s(&b, "flow_id"),
        PUBLIC,
        &URL_SAFE_NO_PAD.encode([3; 32]),
        s(&b, "challenge")
    )
    .is_err());
    let b = body(&observation("worker:cortexkit-account:accepted"), "request");
    assert!(worker_transcript(ACCOUNT, MACHINE_ID, s(&b, "challenge"), RELAY_AUD).is_err());
    assert!(worker_transcript(ACCOUNT, MACHINE_ID, s(&b, "challenge"), "cortexkit-fed").is_err());
    assert!(worker_transcript(
        "01K00000000000000000000081",
        MACHINE_ID,
        s(&b, "challenge"),
        ACCOUNT_AUD
    )
    .is_err());
    let b = body(&observation("permit:authorize"), "request");
    assert!(permit_transcript(
        ACCOUNT,
        MACHINE_ID,
        "github",
        MACHINE_ID,
        s(&b, "challenge")
    )
    .is_err());
}

#[test]
fn approval_url_and_terminal_text_are_bound_and_safe() {
    let client = AccountClient::new("https://account.cortexkit.io").unwrap();
    let value = body(&observation("enrollment:start"), "reply");
    let start: Start = serde_json::from_value(value.clone()).unwrap();
    validate_start(&client, &start, true).unwrap();
    for (field, bad) in [
        (
            "approval_url",
            json!(start
                .approval_url
                .replace("account.cortexkit.io", "attacker.test")),
        ),
        (
            "approval_url",
            json!(format!(
                "{}&flow_id={}",
                start.approval_url.as_str(),
                start.flow_id
            )),
        ),
        ("comparison_phrase", json!("\u{1b}[2Jinjected")),
        ("paste_user_code", json!(null)),
        ("paste_user_code", json!("AAAA-!!!!")),
    ] {
        let mut value = value.clone();
        value[field] = bad;
        assert!(validate_start(&client, &serde_json::from_value(value).unwrap(), true).is_err());
    }
}

#[test]
fn strict_signer_json_refuses_unknown_duplicate_multiline_wrong_key_and_signature() {
    let payload = b"proof";
    let good = sign_json(payload).to_string();
    parse_signature(good.as_bytes(), payload).unwrap();
    for bad in [
        good.replace("\"key_id\":", "\"key_id\":\"21fe31dfa154a261\",\"key_id\":"),
        good.replace("}", ",\"extra\":1}"),
        format!("{good}\n{good}\n"),
        good.replace(PUBLIC, &PUBLIC.to_uppercase()),
        good.replace("21fe31dfa154a261", "bad"),
    ] {
        assert!(parse_signature(bad.as_bytes(), payload).is_err());
    }
    assert!(parse_signature(good.as_bytes(), b"other").is_err());
}

#[cfg(feature = "test-seam")]
#[test]
fn fake_auth_checks_exact_sign_argv_stdin_and_refusal() {
    let dir = dir();
    let script = platform::vault_path(dir.path());
    #[cfg(unix)]
    fs::write(
        &script,
        format!(
            "#!/usr/bin/env python3\nimport sys\nargs=sys.argv[1:]\n{}",
            signing_script()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    #[cfg(windows)]
    platform::native_vault(dir.path(), json!({"mode":"sign"}));
    let signer = VaultSigner::new(script.clone());
    let result = signer.sign(b"no trailing newline").unwrap();
    assert_eq!(
        result.signature_hex,
        hex(&key().sign(b"no trailing newline").to_bytes())
    );
    #[cfg(unix)]
    fs::write(&script, "#!/bin/sh\nprintf 'refused' >&2\nexit 1\n").unwrap();
    #[cfg(windows)]
    platform::native_vault(
        dir.path(),
        json!({"mode":"sign", "refuse":true, "stderr":"refused", "exit":1}),
    );
    assert!(matches!(signer.sign(b"proof"), Err(Error::Vault)));
    let good = sign_json(b"proof").to_string();
    #[cfg(unix)]
    fs::write(&script, format!("#!/usr/bin/env python3\nimport sys\nsys.stdin.buffer.read()\nprint({good:?})\nsys.exit(1)\n")).unwrap();
    #[cfg(windows)]
    platform::native_vault(
        dir.path(),
        json!({"mode":"sign", "stdout":format!("{good}\n"), "exit":1}),
    );
    assert!(signer.sign(b"proof").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_is_exclusive_constant_time_bound_single_use_and_scrubs_query() {
    let listener = Loopback::bind().unwrap();
    #[cfg(feature = "test-seam")]
    let released = listener.owner_release_probe();
    #[cfg(feature = "test-seam")]
    assert!(released.upgrade().is_some());
    let port = listener.port;
    let secret = listener.secret.clone();
    let flow = MACHINE_ID;
    assert!(TcpListener::bind(("127.0.0.1", port)).is_err());
    let code = URL_SAFE_NO_PAD.encode([7; 32]);
    let target = format!("/machine-enroll/complete?flow={flow}&secret={secret}&code={code}");
    let task = tokio::spawn(listener.wait(flow, Duration::from_secs(5)));
    let request = |path: &str| {
        let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            socket,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        reply
    };
    for bad in [
        target.replace(flow, ACCOUNT),
        target.replace(&secret, &URL_SAFE_NO_PAD.encode([9; 32])),
        target.replace(&format!("code={code}"), "error=declined"),
        format!("{target}&flow={flow}"),
        target.replace("/complete?", "/other?"),
    ] {
        assert!(request(&bad).starts_with("HTTP/1.1 410"));
    }
    let first = request(&target);
    assert!(first.starts_with("HTTP/1.1 303"));
    assert!(first.contains("Location: /machine-enroll/done\r\n"));
    assert!(
        request(&target).starts_with("HTTP/1.1 410"),
        "a second tab must be refused without spending twice"
    );
    // A spare browser socket gets the closing message when its header read times
    // out. Wait for that reply before making the real GET so the spare comes first.
    let mut spare = TcpStream::connect(("127.0.0.1", port)).unwrap();
    spare
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut fallback = String::new();
    spare.read_to_string(&mut fallback).unwrap();
    assert!(fallback.starts_with("HTTP/1.1 200"));
    assert!(fallback.contains("Return to your terminal to check the result."));
    let clean = request("/machine-enroll/done");
    assert!(clean.starts_with("HTTP/1.1 200"));
    assert!(clean.contains("Return to your terminal to check the result."));
    for page in [&first, &fallback, &clean] {
        for header in [
            "Cache-Control: no-store",
            "Referrer-Policy: no-referrer",
            "default-src 'none'",
        ] {
            assert!(page.contains(header));
        }
        for absent in [&code, &secret, "<script", "<img", "?flow=", "Referer:"] {
            assert!(!page.contains(absent));
        }
    }
    assert!(task.await.unwrap().is_ok_and(|received| received == code));
    #[cfg(feature = "test-seam")]
    assert!(
        released.upgrade().is_none(),
        "the original listener must be closed"
    );
    let source = include_str!("../src/machine_listener.rs");
    assert!(source.contains("TcpListener::bind(\"127.0.0.1:0\")"));
    assert!(source.contains("flow_bytes.ct_eq(&expected_flow) & got_secret.ct_eq(&expected)"));
}

#[cfg(unix)]
fn fake_vault(root: &std::path::Path, existing: bool) -> std::path::PathBuf {
    if existing {
        fs::write(
            root.join("key-present"),
            "[\"signing:ck-account-machine:1\"]",
        )
        .unwrap();
    }
    let script = root.join("ck-auth");
    let content=format!(r#"#!/usr/bin/env python3
import sys, pathlib, json
args=sys.argv[1:]
root=pathlib.Path(__file__).parent
with (root/'argv.jsonl').open('a') as log: log.write(json.dumps(args)+'\n')
keys=json.loads((root/'key-present').read_text()) if (root/'key-present').exists() else []
if args[0] == 'sign':
    payload=sys.stdin.buffer.read()
    with (root/'signed-messages.jsonl').open('a') as log: log.write(json.dumps(payload.decode())+'\n')
{sign}
if args == ['list', '--json']:
    print(json.dumps(dict(v=1, credentials=[dict(id=key, state='active') for key in keys])))
elif args[0] == 'mint-signing-key':
    assert args[1] == '--id' and args[3:] == ['--operator-sign']
    if args[2].startswith('signing:ck-account-machine:'):
        assert args[2] not in keys
        keys.append(args[2])
        (root/'key-present').write_text(json.dumps(keys))
        (root/'minted').write_text(args[2])
    else: assert args[2].startswith('signing:ck-account-step-up:')
    print('public_key_hex {PUBLIC}')
    print('key_id 21fe31dfa154a261')
elif args[0] == 'remove':
    assert args[1] == '--id' and args[2].startswith('signing:ck-account-step-up:')
    (root/'ephemeral-removed').write_text(args[2])
else: raise AssertionError(args)
"#,sign=signing_script().replace("input=sys.stdin.buffer.read()", "input=payload").replace("assert args[1:] == ['--id','signing:ck-account-machine:1','--payload-file','-']", "assert args[1] == '--id' and args[2].startswith('signing:ck-account-') and args[3:] == ['--payload-file','-']").lines().map(|l|format!("    {l}")).collect::<Vec<_>>().join("\n"));
    fs::write(&script, content).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    script
}

#[cfg(windows)]
fn fake_vault(root: &std::path::Path, existing: bool) -> std::path::PathBuf {
    if existing {
        fs::write(
            root.join("key-present"),
            "[\"signing:ck-account-machine:1\"]",
        )
        .unwrap();
    }
    platform::native_vault(root, json!({"mode":"machine"}))
}

#[cfg(feature = "test-seam")]
#[test]
fn vault_mints_once_or_rediscovers_existing_public_key_without_export() {
    for existing in [false, true] {
        let dir = dir();
        let signer = VaultSigner::new(fake_vault(dir.path(), existing));
        assert_eq!(signer.ensure_key(|| ()).unwrap(), PUBLIC);
        assert_eq!(signer.ensure_key(|| ()).unwrap(), PUBLIC);
        assert_eq!(dir.path().join("minted").exists(), !existing);
        for entry in fs::read_dir(dir.path()).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            assert!(!bytes
                .windows(SEED.len())
                .any(|window| window == SEED.as_bytes()));
        }
    }
}

#[test]
fn login_binary_enrolls_once_then_exchanges_without_another_human_login() {
    let server = Server::new(
        [
            "enrollment:start",
            "enrollment:challenge",
            "enrollment:complete",
            "enroll:accepted",
            "worker:cortexkit-account:challenge",
            "worker:cortexkit-account:accepted",
        ]
        .map(observation)
        .to_vec(),
    );
    let dir = dir();
    let auth = fake_vault(dir.path(), false);
    let code = body(&observation("enrollment:complete"), "request")["completion_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let run = |input: &str, expected_account: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args([
                "--base-url",
                &server.base,
                "--no-browser",
                "login",
                "--paste",
                "--account",
                expected_account,
            ])
            .env("CK_ACCOUNT_TEST_SYSTEM_NAME", "Vector workstation")
            .env("CK_AUTH_BIN", &auth)
            .env(platform::STATE_ENV, dir.path().join("state"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let first = run(&format!("{code}\n"), "Vector-Owner");
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let output = String::from_utf8_lossy(&first.stdout);
    assert!(output.contains("01a0-2b39-b718"));
    assert!(output.contains("FG4H-1T7A"));
    assert!(!output.contains(&code));
    assert!(!output.contains("eyJ"));
    let second = run("", &pending_machine().account);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(String::from_utf8_lossy(&second.stdout).contains("already in your account"));
    assert!(!dir
        .path()
        .join("state/cortexkit/account/account.jwt")
        .exists());
    let saved = Machine::load(&dir.path().join("state/cortexkit/account/machine.json")).unwrap();
    assert_eq!(saved.key_id.as_deref(), Some(MACHINE_ID));
    server.finish();
}

fn r6_vectors() -> Value {
    serde_json::from_str(include_str!("fixtures/machine-key/r6-methods.json")).unwrap()
}

fn r6_observation(name: &str) -> Value {
    r6_vectors()["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["name"] == name)
        .unwrap_or_else(|| panic!("missing r6 observation {name}"))
        .clone()
}

// GitHub is in vectors.json. The r6 corpus has passkey, Apple and Google enrollment
// recordings, including variants for private relay or no verified email. Read the
// original observations so the completion replies are decoded without adapters.
fn method_enrollment(method: &str, phase: &str) -> Value {
    match method {
        "passkey" | "apple" | "google" => {
            r6_observation(&format!("r6:{method}:machine_enroll:{phase}"))
        }
        "apple:relay-email" | "apple:unverified-email" | "google:unverified-email" => {
            let (method, variant) = method.split_once(':').unwrap();
            r6_observation(&format!("r6:{method}:machine_enroll:{variant}:{phase}"))
        }
        "github" => vectors()["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["name"] == format!("enrollment:{phase}"))
            .unwrap()
            .clone(),
        _ => panic!("unsupported enrollment test method {method}"),
    }
}

fn start_with_platform(mut step: Value) -> Value {
    let mut expected = body(&step, "request");
    assert!(expected.get("platform").is_none());
    // The account service accepts optional platform metadata, which this CLI always
    // sends as the only allowed difference from the recording (all other keys must match).
    expected["platform"] = json!(build_platform());
    step["request"]["body"] = json!(expected.to_string());
    step
}

fn registration_step(completion: &Value) -> Value {
    let completed: Completed = serde_json::from_value(body(completion, "reply")).unwrap();
    let claims = jwt_claims(&completed.attestation).unwrap();
    let transcript = format!(
        "cortexkit-machine-enroll|v1|account.cortexkit.io|{}|{}|{}|-|{}",
        s(&claims, "account"),
        PUBLIC,
        s(&claims, "jti"),
        hash(b"Vector workstation")
    );
    let mut step = observation("enroll:accepted");
    step["request"]["headers"]["Authorization"] =
        json!(format!("Bearer {}", completed.authorization.as_str()));
    step["request"]["body"] = json!(json!({
        "attestation": completed.attestation.as_str(),
        "ed25519_pubkey_hex": PUBLIC,
        "label": "Vector workstation",
        "replaces": null,
        "sig_hex": hex(&key().sign(transcript.as_bytes()).to_bytes()),
    })
    .to_string());
    step
}

fn run_method_login(
    server: &Server,
    dir: &tempfile::TempDir,
    method: &str,
    account: &str,
    label: &str,
    code: &str,
) -> std::process::Output {
    let auth = fake_vault(dir.path(), false);
    let mut child = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            &server.base,
            "--no-browser",
            "login",
            "--paste",
            "--account",
            account,
            "--method",
            method,
        ])
        .env("CK_ACCOUNT_TEST_SYSTEM_NAME", label)
        .env("CK_AUTH_BIN", auth)
        .env(platform::STATE_ENV, dir.path().join("state"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{code}").unwrap();
    child.wait_with_output().unwrap()
}

// The sign-in each recording asserts, as an operator would pass it to `--account`.
fn recorded_account(recording: &str) -> &'static str {
    match recording {
        "github" => "Vector-Owner",
        "apple" | "google" => "r6@example.test",
        "apple:relay-email" => "r6@privaterelay.appleid.com",
        // Passkey and sign-ins without a verified address name only the account.
        "passkey" | "apple:unverified-email" | "google:unverified-email" => {
            "01K00000000000000000000090"
        }
        _ => panic!("no recorded account for {recording}"),
    }
}

fn check_recorded_method_enrollment(recording: &str) {
    let method = recording.split(':').next().unwrap();
    let start = start_with_platform(method_enrollment(recording, "start"));
    let completion = method_enrollment(recording, "complete");
    let code = body(&completion, "request")["completion_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let handback = method_enrollment(recording, "confirm");
    assert!(
        s(&handback["reply"], "body").contains(&code),
        "the pasted code comes from explicit browser confirmation"
    );
    let challenge = method_enrollment(recording, "challenge");
    let identity = completion_identity(s(&body(&challenge, "reply"), "challenge")).unwrap();
    let server = Server::new(vec![
        start.clone(),
        challenge,
        completion.clone(),
        registration_step(&completion),
    ]);
    let dir = dir();
    let result = run_method_login(
        &server,
        &dir,
        method,
        recorded_account(recording),
        "Vector workstation",
        &code,
    );
    server.finish();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let output = String::from_utf8_lossy(&result.stdout);
    let reply = body(&start, "reply");
    // Piped stdin does not echo the pasted code or add a newline after the prompt.
    // The confirmation prints the identity on the same stdout line as that prompt.
    let expected_line = format!(
        "Paste the completion code from the confirmed browser page: {}",
        identity.display_line()
    );
    assert!(
        output.lines().any(|line| line == expected_line),
        "{recording}: expected {expected_line:?} in stdout"
    );
    // The page can end the sign-in without telling this command, which then still waits.
    let stop = output.find("this command still waits: press Ctrl-C here to stop it");
    assert!(stop.is_some() && stop < output.find("Paste the completion code"));
    assert!(output.contains(s(&reply, "comparison_phrase")));
    assert!(output.contains(s(&reply, "paste_user_code")));
    assert!(output.contains("Machine enrolled for account"));
    assert!(!output.contains(&code));
    assert!(!output.contains("eyJ"));
    let saved = Machine::load(&dir.path().join("state/cortexkit/account/machine.json")).unwrap();
    let completed = body(&completion, "reply");
    assert_eq!(
        saved.account,
        jwt_claims(s(&completed, "attestation")).unwrap()["account"]
    );
    assert!(saved.key_id.is_some());
    assert_eq!(saved.signin_method.as_deref(), Some(method));
    assert!(!dir
        .path()
        .join("state/cortexkit/account/account.jwt")
        .exists());
}

#[test]
fn passkey_login_start_body_and_handback_match_recorded_ceremony() {
    check_recorded_method_enrollment("passkey");
}

#[test]
fn github_login_start_body_and_handback_match_recorded_ceremony() {
    check_recorded_method_enrollment("github");
}

#[test]
fn google_login_with_verified_email_matches_recorded_ceremony() {
    check_recorded_method_enrollment("google");
}

#[test]
fn google_login_without_verified_email_matches_recorded_ceremony() {
    check_recorded_method_enrollment("google:unverified-email");
}

#[test]
fn apple_login_start_body_and_handback_match_recorded_ceremony() {
    check_recorded_method_enrollment("apple");
}

#[test]
fn apple_relay_address_login_matches_recorded_ceremony() {
    check_recorded_method_enrollment("apple:relay-email");
}

#[test]
fn apple_login_without_verified_address_matches_recorded_ceremony() {
    check_recorded_method_enrollment("apple:unverified-email");
}

#[test]
fn apple_login_reaches_machine_enrollment_start() {
    let mut step = constructed_step(
        "/v1/machine/enroll/start",
        "POST",
        json!({
            "method": "apple",
            "ed25519_pubkey_hex": PUBLIC,
            "label": "Apple workstation",
            "replaces": null,
            "platform": build_platform(),
            "handoff_mode": "paste",
        }),
        json!({"error": "authentication_unavailable"}),
    );
    step["reply"]["status"] = json!(503);
    let server = Server::new_guarded(vec![step]);
    let result = run_method_login(
        &server,
        &dir(),
        "apple",
        "r6@example.test",
        "Apple workstation",
        "",
    );
    assert!(!result.status.success());
    assert_eq!(
        String::from_utf8_lossy(&result.stderr),
        "ck account: account service refused the request (503 Service Unavailable). Authentication is temporarily unavailable. [authentication_unavailable]\n"
    );
    assert_eq!(
        server
            .bodies("POST /v1/machine/enroll/start HTTP/1.1")
            .len(),
        1
    );
    server.finish();
}

#[test]
fn passkey_login_prints_recorded_server_refusals_without_fallback() {
    // The unavailable passkey start is in r6-methods.json. Disabled-method 403 is
    // recorded only in vectors.json; replay its reply to the passkey start request.
    let unavailable = r6_observation("r6:refusal:authentication_unavailable");
    let unsupported = vectors()["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| {
            o["request"]["path"] == "/v1/machine/enroll/start"
                && o["reply"]["status"] == 403
                && body(o, "reply")["error"] == "enrollment_method_unsupported"
        })
        .unwrap()
        .clone();
    for (recorded, expected) in [
        (unavailable.clone(), "ck account: account service refused the request (503 Service Unavailable). Authentication is temporarily unavailable. [authentication_unavailable]\n"),
        (unsupported, "ck account: account service refused the request (403 Forbidden). This sign-in method is not enabled for enrollment. [enrollment_method_unsupported]\n"),
    ] {
        let mut step = start_with_platform(unavailable.clone());
        step["reply"] = recorded["reply"].clone();
        let server = Server::new(vec![step]);
        let result = run_method_login(
            &server,
            &dir(),
            "passkey",
            recorded_account("passkey"),
            "Refusal workstation",
            "",
        );
        assert!(!result.status.success());
        assert_eq!(String::from_utf8_lossy(&result.stderr), expected);
        assert!(!String::from_utf8_lossy(&result.stdout).contains("Machine enrolled"));
        server.finish();
    }
}

#[tokio::test]
async fn passkey_enrollment_stays_pending_under_enforcement_just_like_github() {
    let cases = recorded_machine_replies();
    let pending = cases_for(&cases, "POST /v1/machine/keys")
        .into_iter()
        .find(|case| case["case"] == "enforced, pending")
        .unwrap();
    let (status, reply) = recorded_reply(pending);
    assert_eq!(status, 200);
    assert!(matches!(
        KeyResult::decode(reply.clone()).unwrap(),
        KeyResult::Pending(_)
    ));
    for method in ["github", "passkey"] {
        let completion = method_enrollment(method, "complete");
        let mut registration = registration_step(&completion);
        // The device-approval recording uses a different account and key. Rebind its
        // view to each ceremony, retaining its pending state, holds, delays and opaque
        // token; this composes the fixtures, not a recorded passkey-enforced ceremony.
        let mut pending_reply = reply.clone();
        let completed = body(&completion, "reply");
        let claims = jwt_claims(s(&completed, "attestation")).unwrap();
        pending_reply["enrollment"]["account"] = claims["account"].clone();
        pending_reply["enrollment"]["ed25519_pubkey_hex"] = json!(PUBLIC);
        pending_reply["enrollment"]["fingerprint"] = json!(support::standin::fingerprint(PUBLIC));
        pending_reply["enrollment"]["device_name"] = json!("Vector workstation");
        pending_reply["enrollment"]["signin_method"] = json!(method);
        registration["reply"]["status"] = json!(status);
        registration["reply"]["body"] = json!(pending_reply.to_string());
        let server = Server::new(vec![
            method_enrollment(method, "challenge"),
            completion.clone(),
            registration,
        ]);
        let dir = dir();
        let paths = Paths {
            machine: dir.path().join("machine.json"),
            enrollment: dir.path().join("enrollment.json"),
        };
        let start: Start =
            serde_json::from_value(body(&method_enrollment(method, "start"), "reply")).unwrap();
        let request = body(&completion, "request");
        let outcome = enroll(
            &server.client(),
            &TestSigner,
            PUBLIC,
            "Vector workstation",
            &start,
            &unproven(s(&request, "completion_code")),
            &paths,
            &accepting(),
        )
        .await
        .unwrap();
        let EnrollmentOutcome::Pending(stored) = outcome else {
            panic!("{method} must remain pending")
        };
        assert_eq!(stored.device_id, reply["enrollment"]["enrollment_id"]);
        assert_eq!(&*stored.enrollment_token, s(&reply, "enrollment_token"));
        assert_eq!(
            stored.approval_fingerprint,
            pending_reply["enrollment"]["fingerprint"]
        );
        assert_eq!(stored.account, claims["account"]);
        assert_eq!(stored.ed25519_pubkey_hex, PUBLIC);
        assert!(Machine::load(&paths.machine).unwrap().key_id.is_none());
        let saved = cortexkit_account_cli::enrollment_state::load(&paths.enrollment)
            .unwrap()
            .unwrap();
        assert_eq!(saved.service_origin.as_deref(), Some(server.base.as_str()));
        let lifetime = cortexkit_account_cli::approval::ENROLLMENT_TOKEN_LIFETIME_MS;
        let expires = saved
            .token_expires_at_ms
            .expect("new pending tokens need a refresh deadline");
        assert!(!saved.token_nears_expiry(lifetime, expires - lifetime));
        assert!(saved.token_nears_expiry(lifetime, expires - lifetime / 10));
        assert_eq!(saved.device_id, stored.device_id);
        assert_eq!(&*saved.enrollment_token, &*stored.enrollment_token);
        server.finish();
    }
}

#[tokio::test]
async fn lost_enrollment_reply_recovers_from_saved_nonsecret_tuple() {
    let mut lost = observation("enroll:accepted");
    lost["reply"]["lost"] = json!(true);
    let server = Server::new(vec![
        observation("enrollment:challenge"),
        observation("enrollment:complete"),
        lost,
        observation("recover:challenge-disabled"),
        observation("recover:accepted-disabled"),
    ]);
    let start: Start =
        serde_json::from_value(body(&observation("enrollment:start"), "reply")).unwrap();
    let b = body(&observation("enrollment:complete"), "request");
    let dir = dir();
    let enrollment_path = dir.path().join("enrollment.json");
    let state = enroll(
        &server.client(),
        &TestSigner,
        PUBLIC,
        "Vector workstation",
        &start,
        &unproven(s(&b, "completion_code")),
        &Paths {
            machine: dir.path().join("machine.json"),
            enrollment: enrollment_path.clone(),
        },
        &accepting(),
    )
    .await
    .unwrap();
    let EnrollmentOutcome::Active(state) = state else {
        panic!("the first device enrolls active");
    };
    assert_eq!(state.key_id.as_deref(), Some(MACHINE_ID));
    server.finish();
}

#[tokio::test]
async fn catalogued_refusals_fail_closed_without_human_fallback() {
    let catalogue: Value =
        serde_json::from_str(include_str!("fixtures/machine-key/refusals.json")).unwrap();
    assert_eq!(catalogue["invalid_request"], 400);
    assert_eq!(catalogue["enrollment_method_unsupported"], 403);
    assert_eq!(catalogue.as_object().unwrap().len(), 41);
    for (code, status) in catalogue.as_object().unwrap() {
        let mut step = observation("worker:cortexkit-account:challenge");
        step["reply"]["status"] = json!(status);
        step["reply"]["body"] = json!(json!({"error":code}).to_string());
        let server = Server::new(vec![step]);
        let error = machine()
            .exchange(&server.client(), &TestSigner, ACCOUNT_AUD)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(code.as_str()));
        assert!(!error.to_string().contains("login"));
        server.finish();
    }
}

#[test]
fn machine_metadata_rejects_symlinks_foreign_modes_and_corruption() {
    let dir = dir();
    let path = dir.path().join("machine.json");
    machine().save(&path).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    #[cfg(windows)]
    subc_os::windows_acl::test_support::apply_sddl(&path, "D:P(A;;FA;;;WD)", false).unwrap();
    assert!(Machine::load(&path).is_err());
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    #[cfg(windows)]
    {
        fs::remove_file(&path).unwrap();
        machine().save(&path).unwrap();
    }
    let link = dir.path().join("linked.json");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&path, &link).unwrap();
    #[cfg(windows)]
    {
        // A junction is a native reparse fixture that needs no symlink privilege.
        let target = dir.path().join("reparse-target");
        fs::create_dir(&target).unwrap();
        assert!(Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&link)
            .arg(target)
            .status()
            .unwrap()
            .success());
    }
    assert!(Machine::load(&link).is_err());
    fs::write(&path, "{\"account\":\"bad\"}").unwrap();
    assert!(Machine::load(&path).is_err());
}

#[test]
fn callback_refuses_duplicate_secret_unknown_fields_and_noncanonical_code() {
    let secret = URL_SAFE_NO_PAD.encode([1; 32]);
    let code = URL_SAFE_NO_PAD.encode([2; 32]);
    let good = format!("/machine-enroll/complete?flow={MACHINE_ID}&secret={secret}&code={code}");
    for bad in [
        format!("{good}&secret={secret}"),
        format!("{good}&other=x"),
        format!("{good}="),
        format!("{good}#fragment"),
        format!("http://localhost{good}"),
    ] {
        assert!(callback(&bad, 4000, MACHINE_ID, &secret).is_err());
    }
}

fn constructed_step(path: &str, method: &str, request: Value, response: Value) -> Value {
    json!({"request":{"method":method,"path":path,"headers":{},"body":if request.is_null() {String::new()} else {request.to_string()}},"reply":{"status":200,"body":response.to_string()}})
}

fn unbind_status() -> Value {
    let record: Value =
        serde_json::from_str(include_str!("fixtures/webhook-relay/status.jsonl")).unwrap();
    serde_json::from_str(
        &record["body"]
            .as_str()
            .unwrap()
            .replace("<credential_id>", "local_credential")
            .replace("<other_credential_id>", "other_credential")
            .replace("<legacy_credential_id>", "legacy_credential"),
    )
    .unwrap()
}

fn unbind_reads(status: Value, methods: Option<Value>) -> Vec<Value> {
    let mut steps = vec![
        observation("worker:cortexkit-webhook-relay:challenge"),
        observation("worker:cortexkit-webhook-relay:accepted"),
        constructed_step("/v1/relay/github/status", "GET", Value::Null, status),
    ];
    if let Some(methods) = methods {
        let accepted = observation("worker:cortexkit-account:accepted");
        let mut reply = constructed_step(
            "/v1/machine/account",
            "GET",
            Value::Null,
            json!({
                "account_id": ACCOUNT, "created_at_ms": 1_800_000_000_000u64, "methods": methods,
            }),
        );
        reply["request"]["headers"]["Authorization"] =
            json!(format!("Bearer {}", s(&body(&accepted, "reply"), "jwt")));
        if methods.is_null() {
            reply["reply"]["status"] = json!(404);
        }
        steps.extend([
            observation("worker:cortexkit-account:challenge"),
            accepted,
            reply,
        ]);
    }
    steps
}

fn full_unbind_step_up(
    method: &str,
    methods: Option<Value>,
    terminal_input: Option<&str>,
) -> Vec<Vec<String>> {
    let status = unbind_status();
    let generation = status["installations"][0]["binding_gen"].as_u64().unwrap();
    let mut start = observation("relay_installation_unbind:start");
    let mut start_body = body(&start, "request");
    start_body["target"]["binding_gen"] = json!(generation);
    start_body["method"] = json!(method);
    start["request"]["body"] = json!(start_body.to_string());
    start["memory_channel"] = json!(true);
    let human = observation("relay_installation_unbind:start")["request"]["headers"]
        ["Authorization"]
        .as_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap()
        .to_owned();
    let mut completion = observation("relay_installation_unbind:complete");
    let mut completed = body(&completion, "reply");
    // The two pinned fixtures were recorded separately and disagree on installation 42's
    // binding generation: relay status reports 1, while the step-up vector's attestation
    // targets generation 3. This test drives the CLI end to end from status, so the
    // attestation it receives must target generation 1. The fake server therefore
    // re-signs the vector's claims with the target the CLI requested, using the
    // fixtures' published TEST-ONLY issuer seed. The vector's own transcripts and
    // signatures are checked unmodified in the vector tests.
    let mut claims = jwt_claims(s(&completed, "attestation")).unwrap();
    claims["target"] = start_body["target"].clone();
    let header = json!({"alg":"EdDSA","kid":"local-test-issuer","typ":"ck-step-up+jwt"});
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = key().sign(signing_input.as_bytes());
    key()
        .verifying_key()
        .verify_strict(signing_input.as_bytes(), &signature)
        .unwrap();
    completed["attestation"] = json!(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    ));
    completion["reply"]["body"] = json!(completed.to_string());
    completion["memory_channel"] = json!(true);
    let mut challenge = observation("relay_installation_unbind:challenge");
    challenge["memory_channel"] = json!(true);
    challenge["confirmation_method"] = json!(method);
    let mut deletion = constructed_step(
        "/v1/relay/github/installations/42",
        "DELETE",
        Value::Null,
        json!({}),
    );
    deletion["request"]["headers"] = json!({"Authorization":format!("Bearer {}",s(&completed,"jwt")),"CK-Step-Up":s(&completed,"attestation")});
    let explicit = methods.is_none().then_some(method);
    let mut steps = unbind_reads(status, methods);
    let signed_in = json!({"status":"complete","account_jwt":human});
    if method == "passkey" {
        steps.extend([
            constructed_step("/v1/login/passkey/prepare", "POST", json!({"mode":"authenticate"}),
                json!({"login_handle":"bootstrap","mode":"authenticate","expires_in":600,"browser_url":"https://account.cortexkit.io/login/passkey#bootstrap"})),
            constructed_step("/v1/login/verify", "POST", json!({"login_handle":"bootstrap","code":"12345678"}), signed_in),
        ]);
    } else {
        let url = if method == "google" {
            "https://www.google.com/device"
        } else {
            "https://github.com/login/device"
        };
        steps.extend([
            constructed_step("/v1/login/start", "POST", json!({"method":method}),
                json!({"login_handle":"bootstrap","user_code":"ABCD-EFGH","verification_uri":url,"interval":1,"expires_in":60})),
            constructed_step("/v1/login/poll", "POST", json!({"login_handle":"bootstrap"}), signed_in),
        ]);
    }
    steps.extend([start, challenge, completion, deletion]);
    let server = Server::new(steps);
    let dir = dir();
    let code = body(
        &observation("relay_installation_unbind:complete"),
        "request",
    )["completion_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let confirmation = if method == "passkey" {
        "12345678\n"
    } else {
        ""
    };
    let input = format!("{}{confirmation}{code}\n", terminal_input.unwrap_or(""));
    let output = run_unbind(
        &server,
        dir.path(),
        explicit,
        terminal_input.is_some(),
        &input,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("every machine"));
    assert!(text.contains("drop, not pause"));
    assert!(!text.contains(&code));
    server.finish();
    fs::read_to_string(dir.path().join("argv.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn run_unbind(
    server: &Server,
    dir: &std::path::Path,
    explicit: Option<&str>,
    terminal: bool,
    input: &str,
) -> std::process::Output {
    let auth = fake_vault(dir, true);
    machine()
        .save(&dir.join("state/cortexkit/account/machine.json"))
        .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
    command.args([
        "--base-url",
        &server.base,
        "--relay-base-url",
        &server.base,
        "--no-browser",
        "relay",
        "unbind",
        "42",
        "--paste",
    ]);
    if let Some(method) = explicit {
        command.args(["--method", method]);
    }
    if terminal {
        command.env("CK_ACCOUNT_TEST_ASSUME_TTY", "1");
    } else {
        command.env_remove("CK_ACCOUNT_TEST_ASSUME_TTY");
    }
    let mut child = command
        .env("CK_AUTH_BIN", auth)
        .env(platform::STATE_ENV, dir.join("state"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn unbind_binary_uses_authoritative_generation_human_step_up_and_bodyless_delete() {
    full_unbind_step_up("google", None, None);
}

#[test]
fn unbind_ends_when_reading_the_methods_shows_that_the_account_is_deleted() {
    // The steps after the relay's status: a token for the account, then its methods.
    for refused in [3, 5] {
        let mut steps = unbind_reads(unbind_status(), Some(json!([])));
        steps.truncate(refused + 1);
        steps[refused]["reply"]["status"] = json!(403);
        steps[refused]["reply"]["body"] = json!(r#"{"error":"account_deleted"}"#);
        let server = Server::new(steps);
        let output = run_unbind(&server, dir().path(), None, false, "");
        assert_eq!(output.status.code(), Some(5), "{output:?}");
        server.finish();
    }
}

#[test]
fn unbind_uses_the_accounts_passkey_for_both_sign_ins() {
    full_unbind_step_up(
        "passkey",
        Some(json!([{"kind": "passkey", "label": "Passkey"}])),
        None,
    );
}

fn unbind_several_methods() -> Value {
    json!([
        {"kind": "passkey", "label": "Passkey"},
        {"kind": "email", "label": "Email"},
        {"kind": "google", "label": "Google"},
    ])
}

#[test]
fn unbind_without_a_terminal_uses_account_order_or_github_if_unreadable() {
    full_unbind_step_up("google", Some(unbind_several_methods()), None);
    full_unbind_step_up("github", Some(Value::Null), None);
}

#[test]
fn unbind_refuses_email_before_sign_in_or_step_up() {
    let server = Server::new_guarded(unbind_reads(unbind_status(), None));
    let output = run_unbind(&server, dir().path(), Some("email"), false, "");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("An email code can't confirm this change."));
    assert_eq!(
        server.requests.lock().unwrap().len(),
        3,
        "only the relay lookup ran"
    );
    server.finish();
}

#[cfg(feature = "test-seam")]
#[test]
fn unbind_with_a_terminal_uses_the_number_chosen_after_a_wrong_number() {
    full_unbind_step_up("passkey", Some(unbind_several_methods()), Some("8\n2\n"));
}

#[cfg(feature = "test-seam")]
#[test]
fn unbind_with_a_terminal_can_cancel_before_sign_in_or_step_up() {
    for (methods, menu) in [
        (unbind_several_methods(), "  1. Google\n  2. Passkey\n"),
        (
            Value::Null,
            "  1. GitHub\n  2. Google\n  3. Apple\n  4. Passkey\n",
        ),
    ] {
        let server = Server::new_guarded(unbind_reads(unbind_status(), Some(methods)));
        let dir = dir();
        let output = run_unbind(&server, dir.path(), None, true, "8\n\n");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.contains(menu) && text.contains("Please type a number from 1 to "),
            "{text}"
        );
        // An email code can't confirm anything.
        assert!(!text.contains("Email"), "{text}");
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("no new sign-in was started"));
        assert_eq!(server.requests.lock().unwrap().len(), 6);
        server.finish();
    }
}

#[test]
fn full_unbind_step_up_never_mints_or_removes_vault_keys() {
    let calls = full_unbind_step_up("github", None, None);
    assert!(
        !calls.iter().any(|args| args[0] == "mint-signing-key"),
        "step-up minted a vault key: {calls:?}"
    );
    assert!(
        !calls.iter().any(|args| args[0] == "remove"),
        "step-up removed a vault key: {calls:?}"
    );
    assert_eq!(
        calls,
        vec![vec![
            "sign",
            "--id",
            "signing:ck-account-machine:1",
            "--payload-file",
            "-"
        ]],
        "only the initial worker exchange may use the vault"
    );
}

#[test]
fn step_up_signer_generates_distinct_memory_keys_and_signs_exact_payloads() {
    let first = StepUpSigner::generate();
    let second = StepUpSigner::generate();
    assert_ne!(first.public_key().unwrap(), second.public_key().unwrap());
    let signature = first.sign(b"one ceremony's exact transcript").unwrap();
    assert_eq!(signature.public_key_hex, first.public_key().unwrap());
    let reply = json!({"key_id":signature.key_id,"public_key_hex":signature.public_key_hex,"signature_hex":signature.signature_hex}).to_string();
    parse_signature(reply.as_bytes(), b"one ceremony's exact transcript").unwrap();
    assert!(parse_signature(reply.as_bytes(), b"another transcript").is_err());
}

#[tokio::test]
async fn signer_identity_must_match_proposed_and_enrolled_keys() {
    struct WrongSigner;
    impl MachineSigner for WrongSigner {
        fn public_key(&self) -> Result<String, Error> {
            Ok("00".repeat(32))
        }
        fn sign(&self, payload: &[u8]) -> Result<Signature, Error> {
            let mut r = TestSigner.sign(payload)?;
            r.public_key_hex = "00".repeat(32);
            Ok(r)
        }
    }
    let server = Server::new(vec![observation("worker:cortexkit-account:challenge")]);
    assert!(matches!(
        machine()
            .exchange(&server.client(), &WrongSigner, ACCOUNT_AUD)
            .await,
        Err(Error::VaultKeyGone)
    ));
    server.finish();
    let server = Server::new(vec![observation("enrollment:challenge")]);
    let b = body(&observation("enrollment:complete"), "request");
    assert!(matches!(
        complete(
            &server.client(),
            &WrongSigner,
            PUBLIC,
            s(&b, "flow_id"),
            s(&b, "completion_code"),
            ACCOUNT,
        )
        .await,
        Err(Error::Vault)
    ));
    server.finish();
}

#[tokio::test]
async fn enrollment_attestation_cannot_substitute_approved_tuple() {
    for (field, bad) in [
        ("purpose", json!("step_up")),
        ("flow", json!(MACHINE_ID)),
        ("key_fingerprint", json!("00".repeat(32))),
        ("label_hash", json!("00".repeat(32))),
        ("replaces", json!(MACHINE_ID)),
    ] {
        let mut response = observation("enrollment:complete");
        let mut b = body(&response, "reply");
        let token = s(&b, "attestation");
        let mut claims = jwt_claims(token).unwrap();
        claims[field] = bad;
        let parts = token.split('.').collect::<Vec<_>>();
        b["attestation"] = json!(format!(
            "{}.{}.{}",
            parts[0],
            URL_SAFE_NO_PAD.encode(claims.to_string()),
            parts[2]
        ));
        response["reply"]["body"] = json!(b.to_string());
        let server = Server::new(vec![observation("enrollment:challenge"), response]);
        let start: Start =
            serde_json::from_value(body(&observation("enrollment:start"), "reply")).unwrap();
        let b = body(&observation("enrollment:complete"), "request");
        let dir = dir();
        let path = dir.path().join("machine.json");
        assert!(matches!(
            enroll(
                &server.client(),
                &TestSigner,
                PUBLIC,
                "Vector workstation",
                &start,
                &unproven(s(&b, "completion_code")),
                &Paths {
                    machine: path.clone(),
                    enrollment: dir.path().join("enrollment.json"),
                },
                &accepting(),
            )
            .await,
            Err(Error::Invalid)
        ));
        assert!(!path.exists());
        server.finish();
    }
}

#[test]
fn recovery_and_step_up_targets_are_exact_not_guessed() {
    let b = body(&observation("recover:accepted-disabled"), "request");
    for (field, bad) in [
        ("account", json!("01K00000000000000000000081")),
        ("jti", json!(MACHINE_ID)),
        ("label_hash", json!("00".repeat(32))),
        ("replaces", json!(MACHINE_ID)),
    ] {
        let mut tuple = b.clone();
        tuple[field] = bad;
        assert!(recover_transcript(&tuple, s(&b, "challenge")).is_err());
    }
    let client = AccountClient::new("http://127.0.0.1:9").unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    for target in [
        json!({"account":ACCOUNT,"source":"github","installation_id":42}),
        json!({"account":ACCOUNT,"source":"github","installation_id":42,"binding_gen":0}),
        json!({"account":ACCOUNT,"source":"other","installation_id":42,"binding_gen":3}),
        json!({"account":ACCOUNT,"source":"github","installation_id":0,"binding_gen":3}),
    ] {
        assert!(matches!(
            runtime.block_on(start_step_up(
                &client,
                "human",
                PUBLIC,
                &target,
                &Handoff { listener: None },
                cortexkit_account_cli::flow::LoginMethod::Github,
            )),
            Err(Error::Invalid)
        ));
    }
}

#[tokio::test]
async fn machine_success_responses_refuse_unknown_duplicate_and_missing_members() {
    for body in [
        r#"{"challenge":"x","expires_at_ms":1,"other":true}"#,
        r#"{"challenge":"x","challenge":"y","expires_at_ms":1}"#,
        r#"{"challenge":"x"}"#,
    ] {
        let mut step = observation("worker:cortexkit-account:challenge");
        step["reply"]["body"] = json!(body);
        let server = Server::new(vec![step]);
        assert!(matches!(
            machine()
                .exchange(&server.client(), &TestSigner, ACCOUNT_AUD)
                .await,
            Err(Error::Client(
                cortexkit_account_cli::client::ClientError::MalformedResponse(_)
            ))
        ));
        server.finish();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_rejects_wrong_http_host_method_version_and_oversized_requests() {
    let listener = Loopback::bind().unwrap();
    let port = listener.port;
    let code = URL_SAFE_NO_PAD.encode([2; 32]);
    let target = format!(
        "/machine-enroll/complete?flow={MACHINE_ID}&secret={}&code={code}",
        listener.secret
    );
    let task = tokio::spawn(listener.wait(MACHINE_ID, Duration::from_secs(5)));
    for request in [
        format!("POST {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        format!("GET {target} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        format!("GET {target} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"),
        format!(
            "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            port - 1
        ),
        format!(
            "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        ),
        format!(
            "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Padding: {}\r\n\r\n",
            "a".repeat(8300)
        ),
    ] {
        let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
        socket.write_all(request.as_bytes()).unwrap();
        let mut result = String::new();
        let read = socket.read_to_string(&mut result);
        assert!(!result.contains("303"));
        assert!(result.starts_with("HTTP/1.1 410") || read.is_err());
    }
    let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        socket,
        "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    )
    .unwrap();
    let mut result = String::new();
    socket.read_to_string(&mut result).unwrap();
    assert!(result.starts_with("HTTP/1.1 303"));
    let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        socket,
        "GET /machine-enroll/done HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    )
    .unwrap();
    let mut clean = String::new();
    socket.read_to_string(&mut clean).unwrap();
    assert_eq!(task.await.unwrap().unwrap(), code);
}

#[tokio::test]
async fn loopback_timeout_closes_without_downgrading_to_paste() {
    let listener = Loopback::bind().unwrap();
    #[cfg(feature = "test-seam")]
    let owner = listener.owner_release_probe();
    assert!(matches!(
        listener.wait(MACHINE_ID, Duration::ZERO).await,
        Err(Error::Timeout)
    ));
    #[cfg(feature = "test-seam")]
    assert!(owner.upgrade().is_none());
    assert!(Handoff::new(true).unwrap().listener.is_none());
}

#[tokio::test]
async fn empty_worker_tokens_are_not_usable_credentials() {
    let mut empty = observation("worker:cortexkit-account:accepted");
    empty["reply"]["body"] = json!(r#"{"jwt":""}"#);
    let server = Server::new(vec![
        observation("worker:cortexkit-account:challenge"),
        empty,
    ]);
    assert!(matches!(
        machine()
            .exchange(&server.client(), &TestSigner, ACCOUNT_AUD)
            .await,
        Err(Error::Client(
            cortexkit_account_cli::client::ClientError::MalformedResponse(_)
        ))
    ));
    server.finish();
}

#[cfg(feature = "test-seam")]
#[test]
fn mint_metadata_and_signer_output_bounds_fail_closed() {
    let dir = dir();
    let script = platform::vault_path(dir.path());
    for metadata in [
        format!("public_key_hex {PUBLIC}\n"),
        "key_id 21fe31dfa154a261\n".into(),
        format!("public_key_hex {PUBLIC}\npublic_key_hex {PUBLIC}\nkey_id 21fe31dfa154a261\n"),
        format!(
            "public_key_hex {}\nkey_id 21fe31dfa154a261\n",
            PUBLIC.to_uppercase()
        ),
        format!("public_key_hex {PUBLIC}\nkey_id short\n"),
        format!(
            "public_key_hex {}\nkey_id 21fe31dfa154a261\n",
            "00".repeat(32)
        ),
    ] {
        #[cfg(unix)]
        {
            let content=format!("#!/usr/bin/env python3\nimport json, sys\nargs=sys.argv[1:]\nif args == ['list', '--json']: print(json.dumps(dict(v=1, credentials=[])))\nelif args[0]=='mint-signing-key': print({metadata:?})\nelse:\n{}",signing_script().lines().map(|l|format!("    {l}\n")).collect::<String>());
            fs::write(&script, content).unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        }
        #[cfg(windows)]
        platform::native_vault(
            dir.path(),
            json!({"mode":"mint-metadata", "metadata":metadata}),
        );
        assert!(VaultSigner::new(script.clone()).ensure_key(|| ()).is_err());
    }
    let good = sign_json(b"proof").to_string();
    #[cfg(unix)]
    fs::write(&script,format!("#!/usr/bin/env python3\nimport sys\nsys.stdin.buffer.read()\nsys.stdout.write({good:?}.ljust(8193))\n")).unwrap();
    #[cfg(windows)]
    platform::native_vault(
        dir.path(),
        json!({"mode":"sign", "stdout":format!("{good:<8193}")}),
    );
    assert!(VaultSigner::new(script).sign(b"proof").is_err());
}

#[test]
fn sealed_challenge_and_jwt_shapes_are_bounded_not_normalized() {
    let b = body(&observation("worker:cortexkit-account:accepted"), "request");
    let challenge = s(&b, "challenge");
    for bad in [
        format!("{challenge}.extra"),
        format!("{challenge}="),
        "missing-mac".into(),
        format!(
            "{}.{}",
            challenge.split('.').next().unwrap(),
            URL_SAFE_NO_PAD.encode([2; 31])
        ),
    ] {
        assert!(worker_transcript(ACCOUNT, MACHINE_ID, &bad, ACCOUNT_AUD).is_err());
    }
    let mut payload: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(challenge.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    payload["nonce"] = json!("x".repeat(20000));
    let huge = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(payload.to_string()),
        challenge.split('.').nth(1).unwrap()
    );
    assert!(worker_transcript(ACCOUNT, MACHINE_ID, &huge, ACCOUNT_AUD).is_err());
    for jwt in ["no-parts", "a.b.c.d", "a.%%%%.c"] {
        assert!(jwt_claims(jwt).is_err());
    }
    let dir = dir();
    let path = dir.path().join("machine.json");
    machine().save(&path).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    bytes.resize(64 * 1024 + 1, b' ');
    fs::write(&path, bytes).unwrap();
    assert!(Machine::load(&path).is_err());
}

#[test]
fn closed_proof_allowlists_refuse_unknown_even_when_challenge_agrees() {
    for (name, field, value) in [
        ("worker:cortexkit-account:accepted", "aud", "cortexkit-fed"),
        ("permit:authorize", "source", "other"),
    ] {
        let b = body(&observation(name), "request");
        let challenge = s(&b, "challenge");
        let mut payload: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(challenge.split('.').next().unwrap())
                .unwrap(),
        )
        .unwrap();
        payload[field] = json!(value);
        let changed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(payload.to_string()),
            challenge.split('.').nth(1).unwrap()
        );
        if field == "aud" {
            assert!(worker_transcript(ACCOUNT, MACHINE_ID, &changed, value).is_err());
        } else {
            assert!(
                permit_transcript(ACCOUNT, MACHINE_ID, value, s(&b, "request_id"), &changed)
                    .is_err()
            );
        }
    }
    let pretty = serde_json::to_string_pretty(&sign_json(b"proof")).unwrap();
    assert!(parse_signature(pretty.as_bytes(), b"proof").is_err());
}

#[tokio::test]
async fn a_sign_in_whose_signature_fails_leaves_no_unfinished_computer() {
    struct RefusingSigner;
    impl MachineSigner for RefusingSigner {
        fn public_key(&self) -> Result<String, Error> {
            Ok(PUBLIC.into())
        }
        fn sign(&self, payload: &[u8]) -> Result<Signature, Error> {
            if payload.starts_with(b"cortexkit-machine-enroll|") {
                return Err(Error::Vault);
            }
            TestSigner.sign(payload)
        }
    }
    let dir = dir();
    let path = dir.path().join("machine.json");
    let server = Server::new(vec![
        observation("enrollment:challenge"),
        observation("enrollment:complete"),
    ]);
    let start: Start =
        serde_json::from_value(body(&observation("enrollment:start"), "reply")).unwrap();
    let b = body(&observation("enrollment:complete"), "request");
    assert!(matches!(
        enroll(
            &server.client(),
            &RefusingSigner,
            PUBLIC,
            "Vector workstation",
            &start,
            &unproven(s(&b, "completion_code")),
            &Paths {
                machine: path.clone(),
                enrollment: dir.path().join("enrollment.json"),
            },
            &accepting(),
        )
        .await,
        Err(Error::Vault)
    ));
    assert!(matches!(Machine::load(&path), Err(Error::NotEnrolled)));
    server.finish();
}

#[test]
fn explicit_login_rotates_retired_machine_to_next_vault_id_without_removing_old_key() {
    let catalogue: Value =
        serde_json::from_str(include_str!("fixtures/machine-key/refusals.json")).unwrap();
    for (code, pending, different_account) in [
        ("machine_revoked", false, false),
        ("machine_not_found", false, false),
        ("machine_revoked", true, false),
        ("machine_not_found", true, false),
        ("machine_revoked", false, true),
        ("machine_not_found", false, true),
        ("machine_revoked", true, true),
        ("machine_not_found", true, true),
    ] {
        let mut old = machine();
        if different_account {
            old.account = "01K00000000000000000000090".into();
        }
        old.public_key_hex =
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c".into();
        let mut refused = observation(if pending {
            "recover:challenge-disabled"
        } else {
            "worker:cortexkit-account:challenge"
        });
        if pending {
            let mut tuple = body(&refused, "request");
            tuple["account"] = json!(old.account);
            tuple["key_fingerprint"] = json!(fingerprint(&old.public_key_hex).unwrap());
            old.key_id = None;
            old.enrollment_jti = Some(s(&tuple, "jti").into());
            refused["request"]["body"] = json!(tuple.to_string());
        }
        refused["reply"]["status"] = catalogue[code].clone();
        refused["reply"]["body"] = json!(json!({"error":code}).to_string());
        let mut enrolled = observation("enroll:accepted");
        let mut result = body(&enrolled, "reply");
        result["key_id"] = json!("01MCC5RM006NDK01XD1WTB7Z1Q");
        enrolled["reply"]["body"] = json!(result.to_string());
        let server = Server::new(vec![
            refused,
            observation("enrollment:start"),
            observation("enrollment:challenge"),
            observation("enrollment:complete"),
            enrolled,
        ]);
        let dir = dir();
        let auth = fake_vault(dir.path(), true);
        let path = dir.path().join("state/cortexkit/account/machine.json");
        old.save(&path).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args([
                "--base-url",
                &server.base,
                "--no-browser",
                "login",
                "--paste",
                "--account",
                "Vector-Owner",
            ])
            .env("CK_ACCOUNT_TEST_SYSTEM_NAME", "Vector workstation")
            .env("CK_AUTH_BIN", auth)
            .env(platform::STATE_ENV, dir.path().join("state"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let code = body(&observation("enrollment:complete"), "request")["completion_code"]
            .as_str()
            .unwrap()
            .to_owned();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{code}\n").as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout);
        let previous = "This computer was previously in account 01K00000000000000000000090.";
        assert_eq!(text.contains(previous), different_account);
        assert!(
            !text.contains("Join this computer"),
            "--account must skip the question"
        );
        assert!(text.contains("ck auth remove --id signing:ck-account-machine:1"));
        let state = Machine::load(&path).unwrap();
        assert_eq!(
            state.vault_key_id.as_deref(),
            Some("signing:ck-account-machine:2")
        );
        assert_eq!(state.public_key_hex, PUBLIC);
        assert_eq!(state.key_id.as_deref(), Some("01MCC5RM006NDK01XD1WTB7Z1Q"));
        assert_eq!(
            serde_json::from_str::<Value>(
                &fs::read_to_string(dir.path().join("key-present")).unwrap()
            )
            .unwrap(),
            json!([
                "signing:ck-account-machine:1",
                "signing:ck-account-machine:2"
            ])
        );
        let argv = fs::read_to_string(dir.path().join("argv.jsonl")).unwrap();
        assert!(!argv.contains("\"remove\""));
        assert!(argv.contains(
            "[\"sign\", \"--id\", \"signing:ck-account-machine:2\", \"--payload-file\", \"-\"]"
        ));
        server.finish();
    }
}

#[cfg(feature = "test-seam")]
#[test]
fn missing_vault_key_metadata_uses_highest_inventory_id_and_numbers_cannot_wrap() {
    let dir = dir();
    let auth = fake_vault(dir.path(), true);
    fs::write(
        dir.path().join("key-present"),
        r#"["signing:ck-account-machine:1","signing:ck-account-machine:3"]"#,
    )
    .unwrap();
    let signer = VaultSigner::new(auth).for_machine(None).unwrap();
    assert_eq!(signer.credential_id(), "signing:ck-account-machine:3");
    assert_eq!(
        signer.next_machine().unwrap().credential_id(),
        "signing:ck-account-machine:4"
    );
    assert!(signer
        .for_machine(Some("signing:ck-account-machine:18446744073709551615"))
        .unwrap()
        .next_machine()
        .is_err());
    for id in [
        "signing:ck-account-machine:0",
        "signing:ck-account-machine:01",
        "signing:ck-account-machine:x",
    ] {
        assert!(signer.for_machine(Some(id)).is_err());
    }
}

/// Recorded account service replies pin each machine decoder to the reply shape
/// used in each device-approval mode.
fn recorded_machine_replies() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "fixtures/device-approval-server/machine-replies.json"
    ))
    .unwrap()
}

/// One recorded reply as JSON, together with the status the route answered with.
fn recorded_reply(case: &Value) -> (u16, Value) {
    let body: Value = serde_json::from_str(case["reply_bytes"].as_str().unwrap()).unwrap();
    (case["status"].as_u64().unwrap() as u16, body)
}

/// Select the cases for one route in their recorded order.
fn cases_for<'a>(cases: &'a [Value], route: &str) -> Vec<&'a Value> {
    cases.iter().filter(|case| case["route"] == route).collect()
}

/// An independent digest catches any byte change in the recorded replies.
#[test]
fn vendored_machine_replies_match_the_recorded_sha256() {
    let bytes = fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/device-approval-server/machine-replies.json"),
    )
    .unwrap();
    assert_eq!(
        hash(&bytes),
        "225fd244fd2234f0740946285b6ad1f976667c9f50c5e3f6b17c9fec955ade9d",
        "machine-replies.json must stay byte-identical to the recorded service replies"
    );
    let source = fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/device-approval-server/SOURCE"),
    )
    .unwrap();
    assert!(source.starts_with("Recorded account service replies.\n"));
    assert!(source.contains(
        "machine-replies.json 225fd244fd2234f0740946285b6ad1f976667c9f50c5e3f6b17c9fec955ade9d"
    ));
    let cases: Vec<Value> = recorded_machine_replies();
    assert_eq!(
        cases.len(),
        13,
        "expected thirteen recorded machine replies"
    );
}

/// Completion answers `{jwt, attestation}` while device approval is off, and
/// `{enrollment_authorization, attestation}` once it is enforced. The strict decoder
/// accepts exactly those two and reads the same credentials out of both.
#[test]
fn completion_decodes_recorded_replies_for_every_mode() {
    use cortexkit_account_cli::machine::Completed;

    let cases = recorded_machine_replies();
    let recorded = cases_for(&cases, "POST /v1/machine/complete");
    let mut modes = Vec::new();
    for case in recorded {
        let (status, reply) = recorded_reply(case);
        assert_eq!(status, 200, "case {}", case["case"]);
        let completed: Completed = serde_json::from_value(reply.clone())
            .unwrap_or_else(|error| panic!("case {}: {error}", case["case"]));
        assert_eq!(completed.attestation.as_str(), reply["attestation"]);
        let expected = reply["enrollment_authorization"]
            .as_str()
            .or_else(|| reply["jwt"].as_str())
            .unwrap();
        assert_eq!(
            completed.authorization.as_str(),
            expected,
            "case {}",
            case["case"]
        );
        modes.push(case["mode"].as_str().unwrap().to_owned());
    }
    modes.sort();
    assert_eq!(modes, ["enforced", "off", "preparing"]);
}

/// The closed shape still holds on the recorded completion replies: a reply that carries
/// both token names, one member outside the two, or no attestation is refused.
#[test]
fn completion_refuses_replies_outside_its_two_recorded_shapes() {
    use cortexkit_account_cli::machine::Completed;

    let cases = recorded_machine_replies();
    let case = &cases_for(&cases, "POST /v1/machine/complete")[0];
    let (_, mut reply) = recorded_reply(case);
    reply["enrollment_authorization"] = reply["jwt"].clone();
    assert!(
        serde_json::from_value::<Completed>(reply).is_err(),
        "a reply naming both token members is ambiguous and refused"
    );
    let (_, mut reply) = recorded_reply(case);
    reply["device_token"] = json!("invented");
    assert!(serde_json::from_value::<Completed>(reply).is_err());
    let (_, mut reply) = recorded_reply(case);
    reply.as_object_mut().unwrap().remove("attestation");
    assert!(serde_json::from_value::<Completed>(reply).is_err());
}

/// An account that does not enforce device approval answers `POST /v1/machine/keys` and
/// `POST /v1/machine/keys/recover` with `{key_id, created_at_ms}` and no `status`. That is
/// a committed key, so a login that gets it ends active without an enrollment id, exactly
/// as the reply says, rather than failing to decode.
#[tokio::test]
async fn a_key_committed_without_device_approval_finishes_the_enrollment() {
    let cases = recorded_machine_replies();
    let mut seen = Vec::new();
    for route in ["POST /v1/machine/keys", "POST /v1/machine/keys/recover"] {
        for case in cases_for(&cases, route) {
            let (status, reply) = recorded_reply(case);
            if status != 200 || reply.get("status").is_some() || reply.get("key_id").is_none() {
                continue;
            }
            let key_id = reply["key_id"].as_str().unwrap().to_owned();
            let dir = dir();
            // The same key request enrollment makes: the machine state is already saved,
            // and the stand-in answers with the recorded reply for this account.
            let mut first = observation("enroll:accepted");
            first["reply"]["body"] = json!(reply.to_string());
            let server = Server::new(vec![first]);
            let outcome = key_request(&server, &dir, pending_machine()).await;
            server.finish();
            let EnrollmentOutcome::Active(saved) =
                outcome.unwrap_or_else(|error| panic!("{route} {}: {error}", case["case"]))
            else {
                panic!("{} {} must enroll actively", route, case["case"]);
            };
            assert_eq!(saved.key_id.as_deref(), Some(key_id.as_str()));
            assert_eq!(saved.enrollment_jti, None);
            let stored = Machine::load(&dir.path().join("machine.json")).unwrap();
            assert_eq!(stored.key_id.as_deref(), Some(key_id.as_str()));
            seen.push(format!("{route} {}", case["case"].as_str().unwrap()));
        }
    }
    // Off mode on both routes, plus the preparing recover whose result committed while
    // the account was still off. The enforced cases carry a status and are skipped above.
    assert_eq!(
        seen,
        [
            "POST /v1/machine/keys off",
            "POST /v1/machine/keys/recover off",
            "POST /v1/machine/keys/recover preparing, result committed while off",
        ]
    );
}

/// The recorded preparing reply to `POST /v1/machine/keys`: HTTP 503
/// `approval_unavailable` with a 60 second delay. Returned as a stand-in step for the key
/// request, with the recorded bytes as its body.
#[cfg(feature = "test-seam")]
fn preparing_key_step() -> Value {
    let cases = recorded_machine_replies();
    let preparing = cases_for(&cases, "POST /v1/machine/keys")
        .into_iter()
        .find(|case| case["case"] == "preparing")
        .unwrap();
    let (status, refusal) = recorded_reply(preparing);
    assert_eq!(status, 503);
    assert_eq!(refusal["error"], "approval_unavailable");
    assert_eq!(refusal["retry_after_s"], 60);
    let mut step = observation("enroll:accepted");
    step["reply"]["status"] = json!(status);
    step["reply"]["body"] = preparing["reply_bytes"].clone();
    step
}

/// Accepts the account and keeps what is shown.
#[cfg(feature = "test-seam")]
#[derive(Default)]
struct Shown(std::sync::Mutex<Vec<String>>);
#[cfg(feature = "test-seam")]
impl Confirmer for Shown {
    fn interactive(&self) -> bool {
        true
    }
    fn show(&self, line: &str) -> Result<(), Error> {
        self.0.lock().unwrap().push(line.into());
        Ok(())
    }
    fn prompt(&self, _: &str) -> Result<String, Error> {
        Ok("y".into())
    }
}

/// Runs the real `enroll` against a stand-in that answers the completion as recorded and
/// then each key request with the next of `key_steps`. The wait before a retry is
/// recorded instead of slept. Returns the outcome, the waits asked for, the stand-in and
/// the directory holding the saved machine file.
#[cfg(feature = "test-seam")]
async fn enroll_against(
    key_steps: Vec<Value>,
) -> (
    Result<EnrollmentOutcome, Error>,
    Vec<Duration>,
    Server,
    tempfile::TempDir,
) {
    let mut steps = vec![
        observation("enrollment:challenge"),
        observation("enrollment:complete"),
    ];
    steps.extend(key_steps);
    let server = Server::new(steps);
    let start: Start =
        serde_json::from_value(body(&observation("enrollment:start"), "reply")).unwrap();
    let code = body(&observation("enrollment:complete"), "request")["completion_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = dir();
    let waits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = waits.clone();
    let shown = Shown::default();
    let outcome = enroll_with_wait(
        &server.client(),
        &TestSigner,
        PUBLIC,
        "Vector workstation",
        &start,
        &unproven(&code),
        &Paths {
            machine: dir.path().join("machine.json"),
            enrollment: dir.path().join("enrollment.json"),
        },
        &Confirmation {
            confirmer: &shown,
            expected_account: None,
            previous_account: None,
            expected_method: None,
            connected_devices_account: None,
            recorded_account: None,
            for_app: false,
            shared_permissions: None,
        },
        move |delay| {
            recorded.lock().unwrap().push(delay);
            std::future::ready(())
        },
    )
    .await;
    let waits = waits.lock().unwrap().clone();
    // Said through the confirmer, because a program that reads JSON lines gets nothing else.
    let said = shown.0.lock().unwrap();
    let said = said
        .iter()
        .filter(|line| line.contains("Retrying the same request in 60 seconds"));
    assert_eq!(said.count(), waits.len());
    (outcome, waits, server, dir)
}

const KEYS_LINE: &str = "POST /v1/machine/keys HTTP/1.1";

/// A preparing account refuses `POST /v1/machine/keys` temporarily. Enrollment waits the
/// 60 seconds once, sends the same signed body again, and the second reply finishes it.
#[cfg(feature = "test-seam")]
#[tokio::test]
async fn a_preparing_account_waits_the_reported_delay_and_asks_once_more() {
    // The second key request is answered with the ordinary recorded active result.
    let (outcome, waits, server, dir) =
        enroll_against(vec![preparing_key_step(), observation("enroll:accepted")]).await;
    // Checked before joining the stand-in: a client that gave up after the refusal would
    // leave the stand-in waiting for the retry forever.
    let state = match outcome {
        Ok(EnrollmentOutcome::Active(state)) => state,
        Ok(EnrollmentOutcome::Pending(_)) => panic!("the retried request committed the key"),
        Err(error) => panic!("the retried request must commit the key: {error}"),
    };
    assert_eq!(state.key_id.as_deref(), Some(MACHINE_ID));
    assert_eq!(waits, [Duration::from_secs(60)]);
    let bodies = server.bodies(KEYS_LINE);
    assert_eq!(bodies.len(), 2, "one refused key request and one retry");
    assert_eq!(
        bodies[0], bodies[1],
        "the retry repeats the same signed body"
    );
    server.finish();
    let stored = Machine::load(&dir.path().join("machine.json")).unwrap();
    assert_eq!(stored.key_id.as_deref(), Some(MACHINE_ID));
}

/// When the retried key request is refused the same way, the refusal reaches the person
/// as the account service's error, and the client does not wait or ask a third time.
#[cfg(feature = "test-seam")]
#[tokio::test]
async fn a_second_refusal_after_the_wait_is_reported_and_not_retried_again() {
    let (outcome, waits, server, _dir) =
        enroll_against(vec![preparing_key_step(), preparing_key_step()]).await;
    let error = match outcome {
        Err(error) => error,
        Ok(_) => panic!("a second temporary refusal is reported, not swallowed"),
    };
    assert!(
        matches!(
            &error,
            Error::Client(ClientError::Api {
                status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
                code,
                ..
            }) if code == "approval_unavailable"
        ),
        "{error}"
    );
    assert_eq!(
        waits,
        [Duration::from_secs(60)],
        "one wait, before the only retry"
    );
    let bodies = server.bodies(KEYS_LINE);
    assert_eq!(
        bodies.len(),
        2,
        "one refused key request and one refused retry"
    );
    assert_eq!(bodies[0], bodies[1]);
    server.finish();
}

/// Makes one key request the way enrollment does and decodes its reply with the
/// enrollment's own decoder. A temporary refusal comes back as the API error the client
/// would show, so the caller decides whether to wait and ask again.
async fn key_request(
    server: &Server,
    dir: &tempfile::TempDir,
    state: Machine,
) -> Result<EnrollmentOutcome, Error> {
    let completion = observation("enrollment:complete");
    let reply: Value = serde_json::from_str(completion["reply"]["body"].as_str().unwrap()).unwrap();
    let completed: Completed = serde_json::from_value(reply.clone()).unwrap();
    let authorization = reply["enrollment_authorization"]
        .as_str()
        .or_else(|| reply["jwt"].as_str())
        .unwrap()
        .to_owned();
    let claims = jwt_claims(&completed.attestation).unwrap();
    let account = s(&claims, "account").to_owned();
    let jti = s(&claims, "jti").to_owned();
    let label = "Vector workstation";
    state.save(&dir.path().join("machine.json")).unwrap();
    let sig = sign_json(enroll_transcript(&account, PUBLIC, &jti, None, label)?.as_bytes())
        ["signature_hex"]
        .clone();
    let body = json!({
        "attestation": completed.attestation.as_str(),
        "ed25519_pubkey_hex": PUBLIC,
        "label": label,
        "replaces": null,
        "sig_hex": sig,
    });
    let reply = server
        .client()
        .machine_raw(
            reqwest::Method::POST,
            "/v1/machine/keys",
            Some(&body),
            Some(&authorization),
            None,
        )
        .await?;
    if let Some((status, code, _)) = reply.refusal() {
        return Err(Error::Client(ClientError::Api {
            status,
            code,
            pause: None,
        }));
    }
    let result: Value = serde_json::from_slice(&reply.body).map_err(|_| Error::Invalid)?;
    finish(state, result, dir)
}

/// A stored machine with the recorded completion's account and operation jti, which is
/// what the binary saves before its key request.
fn pending_machine() -> Machine {
    let completion = observation("enrollment:complete");
    let reply: Value = serde_json::from_str(completion["reply"]["body"].as_str().unwrap()).unwrap();
    let completed: Completed = serde_json::from_value(reply).unwrap();
    let claims = jwt_claims(&completed.attestation).unwrap();
    let mut state = machine();
    state.account = s(&claims, "account").to_owned();
    state.key_id = None;
    state.enrollment_jti = Some(s(&claims, "jti").to_owned());
    state
}

fn pending_key_reply() -> Value {
    let cases = recorded_machine_replies();
    let case = cases_for(&cases, "POST /v1/machine/keys")
        .into_iter()
        .find(|case| case["case"] == "enforced, pending")
        .unwrap();
    let (_, mut reply) = recorded_reply(case);
    reply["enrollment"]["account"] = json!(pending_machine().account);
    reply["enrollment"]["ed25519_pubkey_hex"] = json!(PUBLIC);
    reply["enrollment"]["fingerprint"] = json!(support::standin::fingerprint(PUBLIC));
    reply
}

#[cfg(feature = "test-seam")]
#[tokio::test]
async fn registration_and_recovery_refuse_duplicate_success_members_before_saving() {
    let active = body(&observation("enroll:accepted"), "reply").to_string();
    let pending = pending_key_reply().to_string();
    let duplicate_key = format!("{{\"key_id\":\"{MACHINE_ID}\",{}", &active[1..]);
    let escaped_key = format!("{{\"key_\\u0069d\":\"{MACHINE_ID}\",{}", &active[1..]);
    let nested = pending.replace(
        "\"account\":",
        &format!("\"account\":\"{}\",\"account\":", pending_machine().account),
    );
    for response in [duplicate_key, escaped_key, nested] {
        let mut registration = observation("enroll:accepted");
        registration["reply"]["body"] = json!(response);
        let (outcome, _, server, dir) = enroll_against(vec![registration]).await;
        assert!(matches!(
            outcome,
            Err(Error::Client(
                cortexkit_account_cli::client::ClientError::MalformedResponse(_)
            ))
        ));
        assert!(Machine::load(&dir.path().join("machine.json"))
            .unwrap()
            .key_id
            .is_none());
        assert!(!dir.path().join("enrollment.json").exists());
        server.finish();

        let mut recovery = observation("recover:accepted-disabled");
        recovery["reply"]["body"] = json!(response);
        let server = Server::new(vec![observation("recover:challenge-disabled"), recovery]);
        let mut state = pending_machine();
        state.save(&dir.path().join("machine.json")).unwrap();
        let outcome = state
            .recover(
                &server.client(),
                &TestSigner,
                &dir.path().join("machine.json"),
                &dir.path().join("enrollment.json"),
            )
            .await;
        assert!(matches!(
            outcome,
            Err(Error::Client(
                cortexkit_account_cli::client::ClientError::MalformedResponse(_)
            ))
        ));
        assert!(Machine::load(&dir.path().join("machine.json"))
            .unwrap()
            .key_id
            .is_none());
        assert!(!dir.path().join("enrollment.json").exists());
        server.finish();
    }
}

#[test]
fn cancelled_recovery_ends_the_run_and_the_next_login_keeps_the_key() {
    for recover_cancelled in [true, false] {
        let dir = dir();
        let machine_path = dir.path().join("state/cortexkit/account/machine.json");
        let mut state = pending_machine();
        if !recover_cancelled {
            state.enrollment_jti = None;
        }
        state.save(&machine_path).unwrap();
        let mut steps = Vec::new();
        if recover_cancelled {
            let mut cancelled = pending_key_reply();
            cancelled["status"] = json!("cancelled");
            cancelled["enrollment"]["state"] = json!("cancelled");
            cancelled
                .as_object_mut()
                .unwrap()
                .remove("enrollment_token");
            cancelled.as_object_mut().unwrap().remove("retry_after_s");
            let mut recovery = observation("recover:accepted-disabled");
            recovery["reply"]["body"] = json!(cancelled.to_string());
            steps.extend([observation("recover:challenge-disabled"), recovery]);
        }
        let completion = method_enrollment("github", "complete");
        steps.extend([
            start_with_platform(method_enrollment("github", "start")),
            method_enrollment("github", "challenge"),
            completion.clone(),
            registration_step(&completion),
        ]);
        let server = Server::new(steps);
        let request = body(&completion, "request");
        let login = || {
            run_method_login(
                &server,
                &dir,
                "github",
                &state.account,
                "Vector workstation",
                s(&request, "completion_code"),
            )
        };
        if recover_cancelled {
            let ended = login();
            assert_eq!(ended.status.code(), Some(3));
            let shown = String::from_utf8_lossy(&ended.stderr).into_owned();
            assert!(
                shown.contains("It can ask again 24 hours after that."),
                "{shown}"
            );
        }
        let output = login();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let saved = Machine::load(&machine_path).unwrap();
        assert_eq!(saved.public_key_hex, PUBLIC);
        assert_eq!(saved.vault_key_id, state.vault_key_id);
        assert!(saved.key_id.is_some());
        server.finish();
    }
}

/// The decoder step of a key reply, the same one enrollment ends with: an active result
/// is saved, a pending one stores its enrollment token for collection, and a cancelled
/// replay says the request is final.
fn finish(
    state: Machine,
    result: Value,
    dir: &tempfile::TempDir,
) -> Result<EnrollmentOutcome, Error> {
    match KeyResult::decode(result).map_err(|_| Error::Invalid)? {
        KeyResult::Active(active) => {
            let mut state = state;
            state.key_id = Some(active.key_id);
            state.enrollment_jti = None;
            state.save(&dir.path().join("machine.json"))?;
            Ok(EnrollmentOutcome::Active(state))
        }
        KeyResult::Pending(_) | KeyResult::Cancelled(_) => Err(Error::Invalid),
    }
}
