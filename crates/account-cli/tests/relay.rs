// The native Windows vault fixture is built only with the opt-in test seam.
#![cfg(feature = "test-seam")]
mod support;

use std::{
    fs,
    io::Write,
    net::TcpListener,
    path::PathBuf,
    process::Command,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use cortexkit_account_cli::relay::{Config, ConnectOptions, Error, Progress, Relay, ROUTES};
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use support::platform;

const ID: &str = "01K71WT4QS7GK80XZ01RZ0AABB";
const OLD: &str = "01K71WT4QS7GK80XZ01RZ0AACC";
const SECRET: &str = "ckwr_supersecret123";
const EXPIRY: &str = "2099-01-01T00:00:00.000Z";
const ROOT: &str = "/v1/relay/github";
const GITHUB_APPS: &str = "github-apps";
const GITHUB_APPS_VECTORS: &str = include_str!("fixtures/webhook-relay/github-apps-routes.jsonl");

fn status(ids: &[&str], installed: bool, consumer: bool) -> Value {
    json!({"source":"github", "credentials":ids.iter().map(|id| child(id, Some(support::MACHINE_ID), None)).collect::<Vec<_>>(),
        "installations":if installed { vec![json!({"installation_id":123,"account_login":"example-org","repository_count":3})] } else { vec![] },
        "consumer":{"connected":consumer,"connected_at":null,"last_close":if consumer {Value::Null} else {json!({"code":4000,"reason":"Consumer offline","at":"2026-10-08T21:00:00.000Z"})}}})
}

fn child(id: &str, parent: Option<&str>, request: Option<&str>) -> Value {
    json!({"id":id,"created_at":"2026-10-08T21:00:00.000Z","parent_key_id":parent,"request_id":request})
}

const LOST_REQUEST: &str = "01K7AZ6Q3V8N9M2P4R00000011";

fn recovery_status(include_mine: bool) -> Value {
    let mut remote = status(&[], true, true);
    remote["credentials"] = json!([
        child("other_machine_child", Some("other_machine"), None),
        child("legacy_child", None, None),
    ]);
    if include_mine {
        remote["credentials"]
            .as_array_mut()
            .unwrap()
            .insert(0, child(OLD, Some(support::MACHINE_ID), Some(LOST_REQUEST)));
    }
    remote
}

fn attempt(state: &str) -> Value {
    json!({"attempt_id":"attempt_1","state":state,"expires_at":EXPIRY,
        "reason":if matches!(state,"refused"|"expired") {json!(state)} else {Value::Null},
        "message":match state {"refused"=>json!("Installation was refused."), "expired"=>json!("This install link has expired."), _=>Value::Null},
        "installations":if state=="connected" {json!([{"installation_id":123,"account_login":"example-org","repository_count":3}])} else {json!([])}})
}

#[derive(Clone)]
struct Step {
    method: String,
    path: String,
    code: u16,
    body: Value,
    raw_body: Option<String>,
    current: Option<&'static str>,
    owned: bool,
    pending_request: bool,
    // When true, this step answers every matching request without advancing
    // to the next step. Only the trailing step may set it: repeated polls
    // share one request line, so a repeated step followed by another step
    // with the same path could not tell which reply to send.
    repeat: bool,
}
impl Step {
    fn requires_owned(mut self) -> Self {
        self.owned = true;
        self
    }

    fn with_pending_request(mut self) -> Self {
        self.pending_request = true;
        self
    }
    fn requires_current(mut self, id: &'static str) -> Self {
        self.current = Some(id);
        self
    }
    fn repeatable(mut self) -> Self {
        self.repeat = true;
        self
    }
}
fn step(method: &'static str, suffix: &str, code: u16, body: Value) -> Step {
    Step {
        method: method.into(),
        path: format!("{ROOT}{suffix}"),
        code,
        body,
        raw_body: None,
        current: None,
        owned: false,
        pending_request: false,
        repeat: false,
    }
}

fn vector_step(file: &str, substitutions: &[(&str, &str)]) -> Step {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/webhook-relay")
        .join(format!("{file}.jsonl"));
    let record: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    step_from_vector(&record, substitutions)
}

fn step_from_vector(record: &Value, substitutions: &[(&str, &str)]) -> Step {
    let mut request_path = record["request"]["path"].as_str().unwrap().to_owned();
    let mut body = record["body"]
        .as_str()
        .unwrap()
        .replace("<other_credential_id>", "other_credential_id")
        .replace("<legacy_credential_id>", "legacy_credential_id");
    for (placeholder, replacement) in substitutions {
        request_path = request_path.replace(placeholder, replacement);
        body = body.replace(placeholder, replacement);
    }
    Step {
        method: record["request"]["method"].as_str().unwrap().to_owned(),
        path: request_path,
        code: record["status"].as_u64().unwrap() as u16,
        body: Value::Null,
        raw_body: Some(body),
        current: None,
        owned: false,
        pending_request: false,
        repeat: false,
    }
}

fn github_apps_case(name: &str, id: &str) -> Step {
    let record = GITHUB_APPS_VECTORS
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|record| record["name"] == name)
        .unwrap_or_else(|| panic!("missing github-apps vector case {name}"));
    step_from_vector(
        &record,
        &[
            ("<slot>", "test-slot"),
            ("<credential_id>", id),
            ("<credential>", SECRET),
            ("<created_at>", "2030-10-08T09:00:00.000Z"),
            ("01K7AZ6Q3V8N9M2P4R00000002", support::MACHINE_ID),
        ],
    )
}

fn vector_value(file: &str) -> Value {
    serde_json::from_str(vector_step(file, &[]).raw_body.as_deref().unwrap()).unwrap()
}
fn start() -> Step {
    step(
        "POST",
        "/connect",
        201,
        json!({"attempt_id":"attempt_1","authorize_url":"https://github.com/login/oauth/authorize?client_id=test-app-id&redirect_uri=https%3A%2F%2Fhooks.cortexkit.io%2Fv1%2Fgithub%2Fsetup&state=one-use","expires_at":EXPIRY}),
    )
}
fn mint() -> Step {
    step(
        "POST",
        "/credentials",
        201,
        json!({"id":ID,"credential":SECRET}),
    )
}
fn revoke(id: &str) -> Step {
    step(
        "DELETE",
        &format!("/credentials/{id}"),
        200,
        json!({"revoked":true}),
    )
}

struct Harness {
    dir: tempfile::TempDir,
    base: String,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<String>>>,
    server: Option<thread::JoinHandle<()>>,
    browser: Arc<AtomicUsize>,
}

impl Harness {
    fn new(steps: Vec<Step>) -> Self {
        Self::new_for_source("github", steps)
    }

    fn new_for_source(source: &'static str, steps: Vec<Step>) -> Self {
        // The state writer walks the parent path with O_NOFOLLOW and refuses any
        // symlink in it. On macOS the default temp dir sits under /var, which is a
        // symlink to /private/var, so root the harness at the resolved path.
        let base = std::env::temp_dir().canonicalize().unwrap();
        let dir = tempfile::tempdir_in(base).unwrap();
        #[cfg(windows)]
        subc_os::windows_acl::create_private_dir(dir.path()).unwrap();
        support::machine()
            .save(&dir.path().join("machine.json"))
            .unwrap();
        // An obsolete human token must never become a fallback credential.
        fs::write(dir.path().join("account.jwt"), "saved.account.jwt\n").unwrap();
        fs::write(
            dir.path().join("vault.json"),
            r#"{"present":false,"grant":false,"fail_put":false}"#,
        )
        .unwrap();
        #[cfg(unix)]
        let script = dir.path().join("ck-auth");
        #[cfg(unix)]
        fs::write(
            &script,
            FAKE_AUTH
                .replace(
                    "# SIGNER",
                    &format!(
                        "if args[0] == 'sign':\n{}",
                        support::signing_script()
                            .lines()
                            .map(|l| format!("    {l}\n"))
                            .collect::<String>()
                    ),
                )
                .replace("relay:github", &format!("relay:{source}")),
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        #[cfg(windows)]
        platform::native_vault(dir.path(), json!({"mode":"relay", "source":source}));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let server_stop = stop.clone();
        let server_requests = requests.clone();
        let log = dir.path().join("order.log");
        let server = thread::spawn(move || {
            let steps: Vec<Step> = steps;
            assert!(
                steps
                    .iter()
                    .take(steps.len().saturating_sub(1))
                    .all(|s| !s.repeat),
                "only the trailing harness step may repeat"
            );
            let mut index = 0usize;
            let mut repeat_hits = 0usize;
            let mut permit_request_id = None;
            let end = Instant::now() + Duration::from_secs(60);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // On macOS an accepted socket inherits the listener's
                        // non-blocking mode (Linux's doesn't), so reads would fail
                        // with WouldBlock before the request arrives.
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let Some(request) = support::read_http_or_gone(&mut stream) else {
                            // The client's final poll can be abandoned at the poll
                            // deadline after its connection was accepted, leaving a
                            // connection with no request behind it. There is no
                            // request line to match, so close it and keep serving;
                            // a request the harness expected but never got still
                            // fails the check at the end.
                            continue;
                        };
                        let path = request.lines().next().unwrap().split(' ').nth(1).unwrap();
                        if path.starts_with("/v1/machine/") {
                            writeln!(
                                fs::OpenOptions::new()
                                    .append(true)
                                    .create(true)
                                    .open(log.with_file_name("machine-requests.log"))
                                    .unwrap(),
                                "{path}"
                            )
                            .unwrap();
                            if let Ok(body) = fs::read_to_string(
                                log.parent().unwrap().join("machine-refusal.json"),
                            ) {
                                support::reply(&mut stream, 401, &body);
                                continue;
                            }
                            let body: Value =
                                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1)
                                    .unwrap();
                            if path.starts_with("/v1/machine/relay-credential/") {
                                assert_eq!(body["source"], source);
                                assert_eq!(body["key_id"], support::MACHINE_ID);
                                let request_id = body["request_id"].as_str().unwrap();
                                if path.ends_with("/challenge") {
                                    permit_request_id = Some(request_id.to_owned());
                                } else {
                                    assert_eq!(permit_request_id.as_deref(), Some(request_id));
                                }
                            }
                            let response = support::account_reply(path, &body);
                            support::reply(&mut stream, 200, &response.to_string());
                            continue;
                        }
                        assert!(request
                            .to_lowercase()
                            .contains("authorization: bearer worker.account.jwt\r\n"));
                        assert!(!request.contains(SECRET));
                        assert!(!request.to_lowercase().contains("ck-step-up:"));
                        if path.ends_with("/credentials") && request.starts_with("POST ") {
                            let body: Value =
                                serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1)
                                    .unwrap();
                            assert_eq!(body["permit"], "test.permit");
                            assert_eq!(
                                permit_request_id.take().as_deref(),
                                body["request_id"].as_str()
                            );
                            cortexkit_account_cli::machine::ulid(
                                body["request_id"].as_str().unwrap(),
                            )
                            .unwrap();
                            assert_eq!(body.as_object().unwrap().len(), 2);
                            let mut state_path = log.parent().unwrap().join("relay.json");
                            if !state_path.exists() {
                                state_path = log
                                    .parent()
                                    .unwrap()
                                    .join("xdg/cortexkit/account/relay.json");
                            }
                            let state: Value =
                                serde_json::from_slice(&fs::read(state_path).unwrap()).unwrap();
                            let pending = &state["sources"][source]["pending_mint"];
                            assert_eq!(
                                pending["request_id"], body["request_id"],
                                "mint must be journaled before POST"
                            );
                            assert_eq!(pending["parent_key_id"], support::MACHINE_ID);
                        } else {
                            assert!(
                                request.split_once("\r\n\r\n").unwrap().1.is_empty(),
                                "only permit mint has a body"
                            );
                        }
                        let line = request.lines().next().unwrap().to_owned();
                        server_requests.lock().unwrap().push(line.clone());
                        writeln!(
                            fs::OpenOptions::new()
                                .append(true)
                                .create(true)
                                .open(&log)
                                .unwrap(),
                            "http {line}"
                        )
                        .unwrap();
                        assert!(index < steps.len(), "unexpected relay request");
                        // A repeatable trailing step answers without advancing, so a
                        // client that polls an unknown number of times stays on it.
                        let repeat = steps[index].repeat;
                        if repeat {
                            repeat_hits += 1;
                        }
                        let mut expected = steps[index].clone();
                        if !repeat {
                            index += 1;
                        }
                        assert_eq!(
                            line,
                            format!("{} {} HTTP/1.1", expected.method, expected.path)
                        );
                        if let Some(id) = expected.current {
                            let state: Value = serde_json::from_slice(
                                &fs::read(log.parent().unwrap().join("relay.json")).unwrap(),
                            )
                            .unwrap();
                            assert_eq!(
                                state["sources"][source]["current"], id,
                                "new id must be recorded before old revoke"
                            );
                        }
                        if expected.owned {
                            let state: Value = serde_json::from_slice(
                                &fs::read(log.parent().unwrap().join("relay.json")).unwrap(),
                            )
                            .unwrap();
                            let id = expected.path.rsplit('/').next().unwrap();
                            let record = &state["sources"][source];
                            assert!(record["ids"].as_array().unwrap().contains(&json!(id)));
                            assert_eq!(record["parent_key_ids"][id], support::MACHINE_ID);
                            assert!(record.get("pending_mint").is_none());
                        }
                        if expected.pending_request {
                            let state: Value = serde_json::from_slice(
                                &fs::read(log.parent().unwrap().join("relay.json")).unwrap(),
                            )
                            .unwrap();
                            let request = state["sources"][source]["pending_mint"]["request_id"]
                                .as_str()
                                .unwrap();
                            if let Some(body) = &mut expected.raw_body {
                                *body = body.replace("<pending_request_id>", request);
                            } else {
                                expected.body = serde_json::from_str(
                                    &expected
                                        .body
                                        .to_string()
                                        .replace("<pending_request_id>", request),
                                )
                                .unwrap();
                            }
                        }
                        if expected.code == 0 {
                            // Commit a live child but close before delivering any response.
                            fs::write(
                                log.parent().unwrap().join("live-credentials.json"),
                                expected.body.to_string(),
                            )
                            .unwrap();
                            continue;
                        }
                        let body = expected
                            .raw_body
                            .unwrap_or_else(|| expected.body.to_string());
                        write!(stream, "HTTP/1.1 {} Reply\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", expected.code, body.len(), body).unwrap();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if server_stop.load(Ordering::SeqCst) || Instant::now() >= end {
                            break;
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("{error}"),
                }
            }
            // Every scripted request must have arrived. A repeatable trailing
            // step still needs at least one hit: a client that never polled
            // must fail here instead of passing with zero polls.
            assert!(
                index == steps.len()
                    || (index + 1 == steps.len() && steps[index].repeat && repeat_hits > 0),
                "expected relay request was never made"
            );
        });
        Self {
            dir,
            base,
            stop,
            requests,
            server: Some(server),
            browser: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn config(&self) -> Config {
        let browser = self.browser.clone();
        Config {
            base_url: self.base.clone(),
            account_base_url: self.base.clone(),
            session_path: self.dir.path().join("machine.json"),
            state_path: self.dir.path().join("relay.json"),
            auth_bin: Some(platform::vault_path(self.dir.path())),
            poll_interval: Duration::from_millis(1),
            poll_timeout: Duration::from_secs(10),
            open_browser: Box::new(move |_| {
                browser.fetch_add(1, Ordering::SeqCst);
                false
            }),
        }
    }
    fn relay(&self) -> Relay {
        Relay::new(self.config()).unwrap()
    }
    fn vault(&self, present: bool, grant: bool, fail: bool) {
        fs::write(
            self.dir.path().join("vault.json"),
            json!({"present":present,"grant":grant,"fail_put":fail}).to_string(),
        )
        .unwrap();
    }
    fn record(&self, id: &str) {
        self.write_journal(&json!({"sources":{"github":{"current":id,"ids":[id]}}}));
    }
    fn record_parent(&self, id: &str, parent_key_id: &str) {
        self.record(id);
        let mut state = self.state();
        state["sources"]["github"]["parent_key_ids"] = json!({id:parent_key_id});
        self.write_journal(&state);
    }
    fn pending(&self, parent: &str) -> Vec<u8> {
        self.write_journal(&json!({"sources":{"github":{"current":null,"ids":[],"pending_mint":{"request_id":"01K7AZ6Q3V8N9M2P4R00000011","parent_key_id":parent}}}}));
        fs::read(self.dir.path().join("relay.json")).unwrap()
    }
    fn write_journal(&self, state: &Value) {
        write_journal(self.dir.path(), state);
    }
    fn state(&self) -> Value {
        serde_json::from_slice(&fs::read(self.dir.path().join("relay.json")).unwrap()).unwrap()
    }
    fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("order.log")).unwrap_or_default()
    }
    fn finish(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.server.take().unwrap().join().unwrap();
    }
    fn assert_private(&self, rendered: &str) {
        assert!(!rendered.contains(SECRET));
        assert!(!rendered.contains("saved.account.jwt"));
        let text = fs::read_to_string(self.dir.path().join("auth.log")).unwrap_or_default();
        assert!(!text.contains(SECRET));
        for line in text.lines() {
            let args: Vec<String> = serde_json::from_str(line).unwrap();
            if args[0] == "put" {
                assert!(args.windows(2).any(|a| a == ["--kind", "opaque"]));
                let index = args.iter().position(|a| a == "--payload-file").unwrap();
                assert!(
                    !PathBuf::from(&args[index + 1]).exists(),
                    "payload file survived the operation"
                );
            }
        }
    }
}

fn write_journal(parent: &std::path::Path, state: &Value) {
    cortexkit_account_cli::secret_file::write_secret_atomic(
        &parent.join("relay.json"),
        &serde_json::to_vec(state).unwrap(),
    )
    .unwrap();
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

#[cfg(unix)]
const FAKE_AUTH: &str = r#"#!/usr/bin/env python3
import json, os, pathlib, sys
root = pathlib.Path(__file__).parent
args = sys.argv[1:]
# SIGNER
with (root / 'auth.log').open('a') as f: f.write(json.dumps(args) + '\n')
with (root / 'order.log').open('a') as f: f.write('auth ' + ' '.join(args) + '\n')
s = json.loads((root / 'vault.json').read_text())
verb = args[0]
if verb == 'list':
    assert args == ['list', '--json']
    credentials = [{'id': 'relay:github', 'state': 'active'}] if s['present'] else []
    print(json.dumps({'v': 1, 'credentials': credentials}))
elif verb == 'grants':
    if s['grant']:
        print('KIND      PRINCIPAL  SELECTOR KIND  SELECTOR      OP    REACHES  GRANTED')
        print('reserved  plexus     exact          relay:github  read        1  1970-01-01 00:00:00')
    else: print('no grants')
elif verb == 'put':
    assert args[1:3] == ['--id','relay:github']
    assert args[args.index('--payload-file')+1] == '-'
    secret = sys.stdin.read()
    assert secret == 'ckwr_supersecret123'
    print(secret)
    if s['fail_put']:
        print('vault rejected ' + secret, file=sys.stderr)
        sys.exit(1)
    assert not s['present'] or '--replace' in args
    s['present'] = True
elif verb in ('grant','revoke-grant'):
    assert args[1:] == ['--principal','reserved:plexus','--selector-kind','exact','--selector','relay:github','--operation','read']
    assert verb != 'grant' or not s['grant'], 'duplicate grant'
    s['grant'] = verb == 'grant'
elif verb == 'remove':
    assert args[1:] == ['--id','relay:github']
    assert s['present'], 'duplicate remove'
    s['present'] = False
else: raise AssertionError('unexpected auth command')
(root / 'vault.json').write_text(json.dumps(s))
"#;

/// Formats unix milliseconds the way the relay does (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
fn relay_time(ms: u64) -> String {
    let (secs, millis) = (ms / 1000, ms % 1000);
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Converts days since 1970 to a calendar date (Howard Hinnant's civil_from_days).
    let z = days as i64 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[test]
fn relay_time_matches_a_known_instant() {
    assert_eq!(relay_time(1_917_680_400_000), "2030-10-08T09:00:00.000Z");
}

/// The relay keeps a spent attempt `pending` for two minutes past `expires_at` so a
/// slow GitHub callback can finish. A poll that stopped at `expires_at` would give
/// up on an install that then completes.
#[tokio::test]
async fn pending_just_past_expiry_keeps_polling_until_connected() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let expired = relay_time(now - 1_000);
    let mut created = start();
    created.body["expires_at"] = json!(expired);
    let mut pending = attempt("pending");
    pending["expires_at"] = json!(expired);
    let mut connected = attempt("connected");
    connected["expires_at"] = json!(expired);
    let h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        created,
        step("GET", "/connect/attempt_1", 200, pending),
        step("GET", "/connect/attempt_1", 200, connected),
        mint(),
    ]);
    let outcome = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert_eq!(
        outcome.message,
        "Connected GitHub: example-org (3 repositories)"
    );
}

#[tokio::test]
async fn full_connect_waits_for_second_poll_and_stores_privately() {
    let mut pending = attempt("pending");
    pending["reason"] = json!("redirect_retry");
    pending["message"] = json!("Please choose a GitHub account and try the redirect again.");
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step("GET", "/connect/attempt_1", 200, pending),
        step("GET", "/connect/attempt_1", 200, attempt("connected")),
        mint(),
    ]);
    let mut events = Vec::new();
    let outcome = h
        .relay()
        .connect("github", ConnectOptions::default(), |event| {
            events.push(event)
        })
        .await
        .unwrap();
    assert_eq!(
        outcome.message,
        "Connected GitHub: example-org (3 repositories)"
    );
    assert_eq!(h.state()["sources"]["github"]["current"], ID);
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
    assert!(h.state()["sources"]["github"]["attempt"].is_null());
    assert_eq!(h.browser.load(Ordering::SeqCst), 1);
    let progress = serde_json::to_string(&events).unwrap();
    assert!(!progress.contains("https://github.com/"));
    assert!(!progress.contains("Please choose a GitHub account"));
    let log = h.log();
    assert!(
        log.find("/connect/attempt_1").unwrap()
            < log.find("POST /v1/relay/github/credentials").unwrap()
    );
    assert!(log.find("POST /v1/relay/github/credentials").unwrap() < log.find("auth put").unwrap());
    assert!(log.find("auth put").unwrap() < log.find("auth grant ").unwrap());
    h.assert_private(&format!("{events:?}{outcome:?}"));
    h.finish();
}

#[tokio::test]
async fn github_not_linked_stops_before_mint() {
    let message = "Link GitHub to your CortexKit account first, then try again.";
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        step(
            "POST",
            "/connect",
            409,
            json!({"error":"github_not_linked","message":message}),
        ),
    ]);
    let error = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), message);
    assert_eq!(h.requests.lock().unwrap().len(), 2);
    assert!(!h.log().contains("/credentials"));
    assert!(!h.log().contains("auth put"));
    assert_eq!(h.browser.load(Ordering::SeqCst), 0);
    h.finish();
}

#[tokio::test]
async fn refused_attempt_shows_local_message_without_mint() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step("GET", "/connect/attempt_1", 200, attempt("refused")),
    ]);
    let error = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "The webhook relay could not complete this operation.\nRun connect again to retry."
    );
    assert!(!h.log().contains("/credentials"));
    assert!(h.state()["sources"]["github"]["attempt"].is_null());
    h.finish();
}

#[tokio::test]
async fn expired_attempt_shows_local_message_without_mint() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step("GET", "/connect/attempt_1", 200, attempt("expired")),
    ]);
    let error = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "The GitHub authorization expired.\nRun connect again to retry."
    );
    assert!(!h.log().contains("/credentials"));
    h.finish();
}

#[tokio::test]
async fn already_connected_never_mints_or_opens_browser() {
    let mut h = Harness::new(vec![step("GET", "/status", 200, status(&[ID], true, true))]);
    h.record(ID);
    h.vault(true, true, false);
    let outcome = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert_eq!(
        outcome.message,
        "Already connected GitHub: example-org (3 repositories)"
    );
    assert_eq!(h.browser.load(Ordering::SeqCst), 0);
    assert!(!h.log().contains("auth put"));
    assert!(!h.log().contains("auth grant "));
    h.finish();
}

#[tokio::test]
async fn abandoned_install_mints_without_new_attempt() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], true, false)),
        mint(),
    ]);
    let outcome = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert_eq!(
        outcome.message,
        "Connected GitHub: example-org (3 repositories)"
    );
    assert_eq!(h.browser.load(Ordering::SeqCst), 0);
    assert_eq!(h.state()["sources"]["github"]["current"], ID);
    h.finish();
}

#[tokio::test]
async fn abandoned_attempt_reuses_recorded_credential_after_install() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], false, false)),
        start(),
        step("GET", "/connect/attempt_1", 200, attempt("connected")),
    ]);
    h.record(ID);
    h.vault(true, true, false);
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert!(!h.log().contains("auth put"));
    h.finish();
}

#[tokio::test]
async fn timeout_keeps_stored_credential_for_retry() {
    // The client polls until the deadline, so the poll count depends on
    // runner speed. Answer the pending poll repeatedly and assert the
    // outcome (timed out after at least one poll) instead of an exact count.
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], false, false)),
        start(),
        step("GET", "/connect/attempt_1", 200, attempt("pending")).repeatable(),
    ]);
    h.record(ID);
    h.vault(true, true, false);
    let mut config = h.config();
    // Poll fast and time out slowly: the first attempt poll lands well
    // before the deadline on any runner, so the timeout no longer races a
    // single poll the way equal 150 ms timeouts and intervals did.
    config.poll_timeout = Duration::from_secs(2);
    config.poll_interval = Duration::from_millis(1);
    let error = Relay::new(config)
        .unwrap()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(error, Error::TimedOut));
    assert_eq!(h.state()["sources"]["github"]["current"], ID);
    let polls = h
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.contains("/connect/attempt_1"))
        .count();
    assert!(
        polls >= 1,
        "expected at least one attempt poll, got {polls}"
    );
    assert!(!h.log().contains("/credentials"));
    assert!(!h.log().contains("auth put"));
    h.finish();
}

#[tokio::test]
async fn put_failure_revokes_new_credential() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], true, false)),
        mint(),
        revoke(ID),
    ]);
    h.vault(false, false, true);
    let error = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "ck-auth could not complete the vault operation."
    );
    assert!(h.state()["sources"]["github"]["ids"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(h.state()["sources"]["github"]["current"].is_null());
    assert!(
        h.log().contains(&format!("DELETE {ROOT}/credentials/{ID}")),
        "newly minted credential was not revoked after put failed"
    );
    assert!(
        h.log().find("auth put").unwrap()
            < h.log()
                .find(&format!("DELETE {ROOT}/credentials/{ID}"))
                .unwrap()
    );
    h.assert_private(&format!("{error:?}"));
    h.finish();
}

#[tokio::test]
async fn rotate_replaces_then_records_then_revokes_old() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[OLD], true, true)),
        mint(),
        step(
            "DELETE",
            &format!("/credentials/{OLD}"),
            404,
            json!({"error":"not_found"}),
        )
        .requires_current(ID),
    ]);
    h.record_parent(OLD, support::MACHINE_ID);
    h.vault(true, true, false);
    h.relay()
        .connect(
            "github",
            ConnectOptions {
                rotate: true,
                add_repositories: false,
                restart: false,
            },
            |_| {},
        )
        .await
        .unwrap();
    let log = h.log();
    assert!(log.find("POST /v1/relay/github/credentials").unwrap() < log.find("auth put").unwrap());
    assert!(
        log.find("auth put").unwrap()
            < log
                .find(&format!("DELETE {ROOT}/credentials/{OLD}"))
                .unwrap()
    );
    assert!(log.contains("--replace"));
    assert_eq!(h.state()["sources"]["github"]["current"], ID);
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
    h.assert_private(&log);
    h.finish();
}

#[tokio::test]
async fn relay_parent_rotate_revokes_journaled_legacy_after_store() {
    let mut remote = status(&[OLD], true, true);
    remote["credentials"][0]["parent_key_id"] = Value::Null;
    remote["credentials"]
        .as_array_mut()
        .unwrap()
        .push(child("unjournaled_legacy", None, None));
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, remote),
        mint(),
        revoke(OLD).requires_current(ID),
    ]);
    h.record(OLD);
    h.vault(true, true, false);
    h.relay()
        .connect(
            "github",
            ConnectOptions {
                rotate: true,
                ..ConnectOptions::default()
            },
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(h.state()["sources"]["github"]["current"], ID);
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
    assert_eq!(
        h.state()["sources"]["github"]["parent_key_ids"],
        json!({ID:support::MACHINE_ID})
    );
    assert!(h.log().find("auth put").unwrap() < h.log().find("DELETE").unwrap());
    assert_eq!(h.requests.lock().unwrap().len(), 3);
    h.finish();
}

/// An id whose revoke failed on an earlier rotate stays in the journal but is no
/// longer `current`. The next rotate must revoke it too: revoking only the previous
/// `current` left a login-era credential live with a consumer connected on it.
#[tokio::test]
async fn rotate_also_revokes_ids_stranded_by_an_earlier_failed_revoke() {
    const STRANDED: &str = "01K71WT4QS7GK80XZ01RZ0AAEE";
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[STRANDED, OLD], true, true)),
        mint(),
        step(
            "DELETE",
            &format!("/credentials/{STRANDED}"),
            200,
            json!({"revoked":true}),
        )
        .requires_current(ID),
        step(
            "DELETE",
            &format!("/credentials/{OLD}"),
            200,
            json!({"revoked":true}),
        )
        .requires_current(ID),
    ]);
    h.write_journal(&json!({"sources":{"github":{"current":OLD,"ids":[STRANDED, OLD]}}}));
    h.vault(true, true, false);
    h.relay()
        .connect(
            "github",
            ConnectOptions {
                rotate: true,
                add_repositories: false,
                restart: false,
            },
            |_| {},
        )
        .await
        .unwrap();
    let log = h.log();
    assert!(log.contains(&format!("DELETE {ROOT}/credentials/{STRANDED}")));
    assert!(log.contains(&format!("DELETE {ROOT}/credentials/{OLD}")));
    assert_eq!(h.state()["sources"]["github"]["current"], ID);
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
    h.finish();
}

#[tokio::test]
async fn rotate_put_failure_preserves_old_credential() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[OLD], true, true)),
        mint(),
        revoke(ID),
    ]);
    h.record(OLD);
    h.vault(true, true, true);
    let error = h
        .relay()
        .connect(
            "github",
            ConnectOptions {
                rotate: true,
                add_repositories: false,
                restart: false,
            },
            |_| {},
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Vault { .. }));
    assert_eq!(h.state()["sources"]["github"]["current"], OLD);
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([OLD]));
    assert!(!h
        .log()
        .contains(&format!("DELETE {ROOT}/credentials/{OLD}")));
    h.assert_private(&format!("{error:?}"));
    h.finish();
}

#[tokio::test]
async fn unknown_source_is_refused_without_http_or_vault() {
    let mut h = Harness::new(vec![]);
    let error = h
        .relay()
        .connect("stripe", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "stripe is not supported yet. Only github is supported."
    );
    assert!(h.log().is_empty());
    h.finish();
}

#[tokio::test]
async fn status_reports_connected_attention_and_not_connected() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        step("GET", "/status", 200, status(&[ID], true, false)),
        step("GET", "/status", 200, status(&[ID], true, true)),
    ]);
    let not_connected = h.relay().status("github", |_| {}).await.unwrap();
    assert_eq!(not_connected.message, "GitHub: not connected");
    h.record(ID);
    h.vault(true, true, false);
    let attention = h.relay().status("github", |_| {}).await.unwrap();
    assert_eq!(
        attention.message,
        "GitHub needs attention (Consumer offline)"
    );
    let merged = attention.with_consumer(
        serde_json::from_value(json!({"connected":true,"connected_at":null,"last_close":null}))
            .unwrap(),
    );
    assert_eq!(merged.message, "GitHub: connected (3 repositories)");
    let mut lines = Vec::new();
    let connected = h
        .relay()
        .status("github", |line| lines.push(line))
        .await
        .unwrap();
    assert_eq!(connected.message, "GitHub: connected (3 repositories)");
    assert_eq!(lines.len(), 6);
    for group in ["this computer", "other computers", "legacy"] {
        assert!(lines
            .iter()
            .any(|line| format!("{line:?}").contains(&format!("Relay credentials ({group}"))));
    }
    h.finish();
}

/// Two children of one computer can leave an unused bearer consuming a live slot.
#[tokio::test]
async fn status_flags_more_than_one_live_relay_credential() {
    let mut h = Harness::new(vec![step(
        "GET",
        "/status",
        200,
        status(&[ID, OLD], true, true),
    )]);
    h.record(ID);
    h.vault(true, true, false);
    let mut lines = Vec::new();
    let outcome = h
        .relay()
        .status("github", |line| lines.push(line))
        .await
        .unwrap();
    assert_eq!(
        outcome.message,
        "GitHub needs attention (more than one relay credential is live for this computer)"
    );
    assert_eq!(
        outcome.live_credential_ids,
        vec![ID.to_string(), OLD.to_string()]
    );
    assert!(lines
        .iter()
        .any(|line| format!("{line:?}").contains(&format!("2 live ({ID}, {OLD})"))));
    h.finish();
}

#[test]
fn webhook_relay_vectors_match_the_recorded_sha256_hashes() {
    let fixture_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/webhook-relay");
    let source = fs::read_to_string(fixture_dir.join("SOURCE")).unwrap();
    let mut lines = source.lines();
    assert_eq!(
        lines.next(),
        Some("Recorded webhook relay service replies.")
    );
    assert_eq!(lines.next(), Some(""));
    let recorded: Vec<_> = lines
        .map(|line| {
            let (file, hash) = line.split_once(' ').unwrap();
            (file, hash)
        })
        .collect();
    assert_eq!(
        recorded.len(),
        11,
        "SOURCE must pin the README and ten vector files"
    );
    assert!(recorded.contains(&(
        "github-apps-routes.jsonl",
        "174dbd691ef778723ffd7eeb66c9a0f694a3c0e8c53239179f24f0a13bc413ec",
    )));

    let expected = [
        ("README.md", "e0f0f5f7", "d0b77c94a"),
        ("connect.jsonl", "f17becec", "d341fa8a9"),
        ("attempt-pending.jsonl", "ff33fd49", "fc3049dd"),
        ("attempt-connected.jsonl", "b4c47440", "ce27f8a"),
        ("attempt-refused.jsonl", "4bf3a84c", "22b8e26ea"),
        ("attempt-expired.jsonl", "2f94df0f", "45a88"),
        ("status.jsonl", "a97cf0a9", "bb71c058b"),
        ("attempt-not-found.jsonl", "ac3d187d", "4487f9dcb"),
        ("github-not-linked.jsonl", "33c47f5f", "428c1282c"),
        ("github-apps-routes.jsonl", "174dbd69", "bc413ec"),
        (
            "attempt-refused-binding-pending.jsonl",
            "833151c9",
            "69f5e273a",
        ),
    ];
    for (file, prefix, suffix) in expected {
        let hash = recorded
            .iter()
            .find_map(|(recorded_file, hash)| (*recorded_file == file).then_some(*hash))
            .unwrap_or_else(|| panic!("SOURCE is missing {file}"));
        #[cfg(unix)]
        let output = Command::new("shasum")
            .args(["-a", "256"])
            .arg(fixture_dir.join(file))
            .output()
            .expect("shasum is required to verify the vendored vector bytes");
        #[cfg(unix)]
        assert!(output.status.success(), "shasum failed for {file}");
        #[cfg(unix)]
        let actual = String::from_utf8(output.stdout).unwrap();
        #[cfg(windows)]
        let actual = {
            use sha2::{Digest, Sha256};
            cortexkit_account_cli::machine::hex(&Sha256::digest(
                fs::read(fixture_dir.join(file)).unwrap(),
            ))
        };
        let actual = actual.split_whitespace().next().unwrap();
        assert_eq!(actual, hash, "{file} differs from SOURCE");
        assert!(
            actual.starts_with(prefix),
            "{file} differs from the pinned SHA-256 prefix"
        );
        assert!(
            actual.ends_with(suffix),
            "{file} differs from the pinned SHA-256 suffix"
        );
    }
}

#[tokio::test]
async fn github_apps_connect_status_rotate_and_disconnect_use_recorded_vectors() {
    let mut disconnect_status = github_apps_case("status-with-credential", ID);
    disconnect_status.body =
        serde_json::from_str(&disconnect_status.raw_body.take().unwrap()).unwrap();
    disconnect_status.body["credentials"]
        .as_array_mut()
        .unwrap()
        .push(child("other-machine", Some("other-key"), None));
    let mut h = Harness::new_for_source(
        GITHUB_APPS,
        vec![
            github_apps_case("pending", ""),
            github_apps_case("credential-mint", OLD),
            github_apps_case("status-with-credential", OLD),
            github_apps_case("status-with-credential", OLD),
            github_apps_case("status-with-credential", OLD),
            github_apps_case("credential-mint", ID),
            github_apps_case("credential-revoke", OLD).requires_current(ID),
            disconnect_status,
            github_apps_case("credential-revoke", ID).requires_owned(),
            github_apps_case("pending", ""),
        ],
    );
    h.record("github-only");
    let relay = h.relay();
    let mut progress = Vec::new();
    let outcome = relay
        .connect(GITHUB_APPS, ConnectOptions::default(), |event| {
            progress.push(event)
        })
        .await
        .unwrap();
    assert_eq!(outcome.source, GITHUB_APPS);
    assert!(outcome.installations.is_empty());
    assert_eq!(outcome.message, "Connected GitHub Apps");
    assert!(!serde_json::to_string(&progress)
        .unwrap()
        .contains("authorization"));
    let status = relay.status(GITHUB_APPS, |_| {}).await.unwrap();
    assert_eq!(status.source, GITHUB_APPS);
    assert_eq!(status.this_computer_credential_ids, [OLD]);
    assert!(status.credential_recorded && status.credential_present && status.credential_live);
    assert!(status.plexus_grant);
    assert_eq!(status.installation_count, 0);
    assert_eq!(
        status.message,
        "GitHub Apps needs attention (Plexus is not connected)"
    );
    let already = relay
        .connect(GITHUB_APPS, ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert_eq!(already.message, "Already connected GitHub Apps");
    relay
        .connect(
            GITHUB_APPS,
            ConnectOptions {
                rotate: true,
                ..Default::default()
            },
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(h.state()["sources"][GITHUB_APPS]["ids"], json!([ID]));
    let outcome = relay.disconnect(GITHUB_APPS, |_| {}).await.unwrap();
    assert_eq!(outcome.source, GITHUB_APPS);
    assert!(h.state()["sources"].get(GITHUB_APPS).is_none());
    assert_eq!(h.state()["sources"]["github"]["current"], "github-only");
    let status = relay.status(GITHUB_APPS, |_| {}).await.unwrap();
    assert!(!status.credential_present && !status.plexus_grant);
    assert_eq!(status.message, "GitHub Apps: not connected");
    assert_eq!(h.browser.load(Ordering::SeqCst), 0);
    assert!(h.log().contains("auth grant --principal reserved:plexus --selector-kind exact --selector relay:github-apps --operation read"));
    assert!(h.log().contains("auth remove --id relay:github-apps"));
    h.assert_private(&h.state().to_string());
    h.finish();
}

#[tokio::test]
async fn github_apps_lost_mint_is_reconciled_by_request_id_before_reminting() {
    let mut committed = github_apps_case("status-with-credential", OLD);
    committed.raw_body = Some(
        committed
            .raw_body
            .unwrap()
            .replace(LOST_REQUEST, "<pending_request_id>"),
    );
    let mut lost = github_apps_case("credential-mint", OLD);
    lost.code = 0;
    lost.body = serde_json::from_str(committed.raw_body.as_deref().unwrap()).unwrap();
    lost.raw_body = None;
    let mut h = Harness::new_for_source(
        GITHUB_APPS,
        vec![
            github_apps_case("pending", ""),
            lost.with_pending_request(),
            committed.with_pending_request(),
            github_apps_case("credential-revoke", OLD).requires_owned(),
            github_apps_case("credential-mint", ID),
        ],
    );
    let relay = h.relay();
    assert!(matches!(
        relay
            .connect(GITHUB_APPS, ConnectOptions::default(), |_| {})
            .await,
        Err(Error::Transport | Error::InvalidResponse)
    ));
    let pending = h.state()["sources"][GITHUB_APPS]["pending_mint"].clone();
    assert_eq!(pending["parent_key_id"], support::MACHINE_ID);
    let live: Value =
        serde_json::from_slice(&fs::read(h.dir.path().join("live-credentials.json")).unwrap())
            .unwrap();
    assert_eq!(live["credentials"][0]["request_id"], pending["request_id"]);
    relay
        .connect(GITHUB_APPS, ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert_eq!(h.state()["sources"][GITHUB_APPS]["ids"], json!([ID]));
    assert!(h.state()["sources"][GITHUB_APPS]
        .get("pending_mint")
        .is_none());
    h.finish();
}

#[tokio::test]
async fn github_apps_status_without_credentials_refuses_before_requesting_a_permit() {
    let mut older_status = github_apps_case("pending", "");
    older_status.body = serde_json::from_str(&older_status.raw_body.take().unwrap()).unwrap();
    older_status
        .body
        .as_object_mut()
        .unwrap()
        .remove("credentials");
    let mut h = Harness::new_for_source(GITHUB_APPS, vec![older_status]);
    let error = h
        .relay()
        .connect(GITHUB_APPS, ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "The github-apps status reply has no credentials array. Update the webhook relay before trying again.");
    let requests = fs::read_to_string(h.dir.path().join("machine-requests.log")).unwrap();
    assert!(!requests.contains("/relay-credential/"));
    assert!(!h.log().contains("auth "));
    assert!(!h.dir.path().join("relay.json").exists());
    h.finish();
}

#[test]
fn cli_github_apps_add_repositories_is_refused_without_network_or_vault() {
    let mut h = Harness::new_for_source(GITHUB_APPS, vec![]);
    let home = support::platform::tempdir();
    let state_home = h.dir.path().join("xdg");
    let account = state_home.join("cortexkit/account");
    fs::create_dir_all(&account).unwrap();
    support::machine()
        .save(&account.join("machine.json"))
        .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--relay-base-url",
            &h.base,
            "--base-url",
            &h.base,
            "relay",
            "connect",
            GITHUB_APPS,
            "--add-repositories",
            "--json",
        ])
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env(platform::STATE_ENV, state_home)
        .env("CK_AUTH_BIN", platform::vault_path(h.dir.path()))
        .output()
        .unwrap();
    assert!(!output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        result["message"],
        "--add-repositories is only supported for github, not github-apps."
    );
    assert!(!h.dir.path().join("machine-requests.log").exists());
    assert!(!h.dir.path().join("auth.log").exists());
    assert!(h.requests.lock().unwrap().is_empty());
    h.finish();
}

#[tokio::test]
async fn recorded_status_vector_decodes_and_disconnect_never_unbinds() {
    assert_eq!(ROUTES.connect, "/v1/relay/{source}/connect");
    assert_eq!(ROUTES.attempt, "/v1/relay/{source}/connect/{id}");
    assert_eq!(ROUTES.status, "/v1/relay/{source}/status");
    assert_eq!(ROUTES.credentials, "/v1/relay/{source}/credentials");
    assert_eq!(ROUTES.credential, "/v1/relay/{source}/credentials/{id}");
    assert_eq!(ROUTES.installation, "/v1/relay/{source}/installations/{id}");
    let mut h = Harness::new(vec![
        vector_step(
            "status",
            &[
                ("<credential_id>", ID),
                ("01K7AZ6Q3V8N9M2P4R00000002", support::MACHINE_ID),
            ],
        ),
        vector_step(
            "status",
            &[
                ("<credential_id>", ID),
                ("01K7AZ6Q3V8N9M2P4R00000002", support::MACHINE_ID),
            ],
        ),
        revoke(ID),
    ]);
    h.record(ID);
    h.vault(true, true, false);

    let status = h.relay().status("github", |_| {}).await.unwrap();
    assert_eq!(status.installation_count, 1);
    assert_eq!(status.repository_count, 2);
    assert!(status.credential_live);
    assert!(!status.consumer.connected);
    let groups = serde_json::to_value(&status).unwrap();
    assert_eq!(groups["this_computer_credential_ids"], json!([ID]));
    assert_eq!(
        groups["other_computers_credential_ids"],
        json!(["other_credential_id"])
    );
    assert_eq!(
        groups["legacy_credential_ids"],
        json!(["legacy_credential_id"])
    );
    assert!(status.message.contains("predates machine sign-in"));
    assert!(status.consumer.connected_at.is_none());
    let close = status.consumer.last_close.unwrap();
    assert_eq!(close.code, 1000);
    assert_eq!(close.reason, "client closed");
    assert_eq!(close.at.millis(), 1_917_680_400_000);

    h.relay().disconnect("github", |_| {}).await.unwrap();
    h.finish();
}

#[tokio::test]
async fn recorded_connect_pending_and_connected_vectors_decode_over_http() {
    let mut h = Harness::new(vec![
        vector_step("status", &[("<credential_id>", ID)]),
        vector_step("connect", &[]),
        vector_step("attempt-pending", &[]),
        vector_step("attempt-connected", &[]),
    ]);
    h.record(ID);
    h.vault(true, true, false);
    let outcome = h
        .relay()
        .connect(
            "github",
            ConnectOptions {
                add_repositories: true,
                ..ConnectOptions::default()
            },
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(outcome.installations[0].account_login, "test-owner");
    assert_eq!(outcome.installation_count, 1);
    assert_eq!(outcome.repository_count, 2);
    h.finish();
}

#[tokio::test]
async fn recorded_attempt_refusal_vectors_map_to_local_messages() {
    for (file, reason, message) in [
        (
            "attempt-refused",
            "github_unavailable",
            "GitHub is temporarily unavailable. Try again in a minute.",
        ),
        (
            "attempt-expired",
            "expired",
            "The GitHub authorization expired.",
        ),
        // The sign-in worked but an installation couldn't be confirmed as bound; the
        // attempt ends and the person runs Connect GitHub again.
        (
            "attempt-refused-binding-pending",
            "binding_pending",
            "The connection is still being confirmed. Try again in a minute.",
        ),
    ] {
        let mut h = Harness::new(vec![
            vector_step("status", &[("<credential_id>", ID)]),
            vector_step("connect", &[]),
            vector_step(file, &[("<attempt_id>", "BwcHBwcHBwcHBwcHBwcHBw")]),
        ]);
        h.record(ID);
        h.vault(true, true, false);
        let error = h
            .relay()
            .connect(
                "github",
                ConnectOptions {
                    add_repositories: true,
                    ..ConnectOptions::default()
                },
                |_| {},
            )
            .await
            .unwrap_err();
        match error {
            Error::AttemptEnded {
                reason: actual_reason,
                message: actual_message,
            } => {
                assert_eq!(actual_reason, reason, "{file}");
                assert_eq!(actual_message, message, "{file}");
            }
            other => panic!("unexpected refusal result for {file}: {other:?}"),
        }
        h.finish();
    }
}

#[tokio::test]
async fn recorded_attempt_not_found_restarts_and_github_not_linked_has_local_guidance() {
    let mut missing = Harness::new(vec![
        vector_step("status", &[("<credential_id>", ID)]),
        vector_step("attempt-not-found", &[]),
        vector_step("connect", &[]),
        vector_step("attempt-connected", &[]),
    ]);
    missing.record(ID);
    missing.vault(true, true, false);
    let mut state = missing.state();
    state["sources"]["github"]["attempt"] = json!({
        "attempt_id":"missing",
        "authorize_url":"https://github.com/apps/test-app/installations/new?state=old",
        "expires_at":EXPIRY
    });
    missing.write_journal(&state);
    let outcome = missing
        .relay()
        .connect(
            "github",
            ConnectOptions {
                add_repositories: true,
                ..ConnectOptions::default()
            },
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(outcome.installations[0].account_login, "test-owner");
    assert_eq!(missing.browser.load(Ordering::SeqCst), 1);
    missing.finish();

    let mut unlinked = Harness::new(vec![
        vector_step("status", &[("<credential_id>", ID)]),
        vector_step("github-not-linked", &[]),
    ]);
    unlinked.record(ID);
    unlinked.vault(true, true, false);
    let error = unlinked
        .relay()
        .connect(
            "github",
            ConnectOptions {
                add_repositories: true,
                ..ConnectOptions::default()
            },
            |_| {},
        )
        .await
        .unwrap_err();
    match error {
        Error::Refused { reason, message } => {
            assert_eq!(reason, "github_not_linked");
            assert_eq!(
                message,
                "Link GitHub to your CortexKit account first, then try again."
            );
        }
        other => panic!("unexpected unlinked response: {other:?}"),
    }
    unlinked.finish();
}

#[tokio::test]
async fn status_names_missing_vault_credential_and_grant() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], true, true)),
        step("GET", "/status", 200, status(&[ID], true, true)),
    ]);
    h.record(ID);
    assert_eq!(
        h.relay().status("github", |_| {}).await.unwrap().message,
        "GitHub needs attention (credential missing from the vault)"
    );
    h.vault(true, false, false);
    assert_eq!(
        h.relay().status("github", |_| {}).await.unwrap().message,
        "GitHub needs attention (Plexus read access is missing)"
    );
    h.finish();
}

#[tokio::test]
async fn disconnect_twice_is_idempotent_and_never_revokes_unrecorded_ids() {
    let unrelated = "01K71WT4QS7GK80XZ01RZ0AADD";
    let mut remote = status(&[ID], true, false);
    remote["credentials"].as_array_mut().unwrap().push(child(
        unrelated,
        Some("another_machine"),
        None,
    ));
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, remote),
        revoke(ID),
        step("GET", "/status", 200, status(&[], true, false)),
    ]);
    h.record(ID);
    h.vault(true, true, false);
    let first = h.relay().disconnect("github", |_| {}).await.unwrap();
    assert_eq!(first.message,"Disconnected. The GitHub App is still installed in your GitHub settings; uninstall it there if you no longer want it.");
    assert!(h.state()["sources"]["github"].is_null());
    let before = h.log();
    let second = h.relay().disconnect("github", |_| {}).await.unwrap();
    assert_eq!(first.message, second.message);
    let after = h.log();
    let suffix = &after[before.len()..];
    assert!(!suffix.contains("DELETE"));
    assert!(!suffix.contains("auth remove"));
    assert!(!suffix.contains("auth revoke-grant"));
    assert!(!after.contains(&format!("DELETE {ROOT}/credentials/{unrelated}")));
    assert_eq!(after.matches("auth remove").count(), 1);
    assert_eq!(after.matches("auth revoke-grant").count(), 1);
    h.finish();
}

#[tokio::test]
async fn disconnect_retry_completes_partially_revoked_state() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], true, false)),
        step(
            "DELETE",
            &format!("/credentials/{ID}"),
            503,
            json!({"error":"consent_unavailable"}),
        ),
        step("GET", "/status", 200, status(&[ID], true, false)),
        revoke(ID),
    ]);
    h.record(ID);
    h.vault(true, true, false);
    assert!(matches!(
        h.relay().disconnect("github", |_| {}).await.unwrap_err(),
        Error::Retryable { .. }
    ));
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
    h.relay().disconnect("github", |_| {}).await.unwrap();
    assert!(h.state()["sources"]["github"].is_null());
    h.finish();
}

#[tokio::test]
async fn resume_after_401_polls_recorded_attempt_without_reopening_browser() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step(
            "GET",
            "/connect/attempt_1",
            401,
            json!({"error":"unauthorized"}),
        ),
        step("GET", "/status", 200, status(&[], false, false)),
        step("GET", "/connect/attempt_1", 200, attempt("connected")),
        mint(),
    ]);
    let error = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "The machine token was refused. Run connect again for a fresh possession proof."
    );
    assert_eq!(
        h.state()["sources"]["github"]["attempt"]["attempt_id"],
        "attempt_1"
    );
    assert_eq!(
        h.state()["sources"]["github"]["attempt"]["expires_at"],
        EXPIRY
    );
    assert!(!h.log().contains("/credentials"));
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert_eq!(h.browser.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.log()
            .matches("POST /v1/relay/github/connect HTTP")
            .count(),
        1
    );
    h.finish();
}

/// A saved attempt from an interrupted run is resumed without saving or repeating its URL.
#[tokio::test]
async fn resumed_attempt_announces_itself_without_saving_or_repeating_its_url() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step(
            "GET",
            "/connect/attempt_1",
            401,
            json!({"error":"unauthorized"}),
        ),
        step("GET", "/status", 200, status(&[], false, false)),
        step("GET", "/connect/attempt_1", 200, attempt("connected")),
        mint(),
    ]);
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert!(h.state()["sources"]["github"]["attempt"]
        .get("authorize_url")
        .is_none());
    let mut events = Vec::new();
    h.relay()
        .connect("github", ConnectOptions::default(), |event| {
            events.push(event)
        })
        .await
        .unwrap();
    let lines: Vec<String> = events
        .iter()
        .map(|event| match event {
            Progress::Message { message } => message.clone(),
        })
        .collect();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("Resuming the GitHub connection")),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("https://github.com/")),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("ck account relay connect github --restart")),
        "{lines:?}"
    );
    h.finish();
}

/// `--restart` abandons the saved attempt and asks the relay for a new one.
#[tokio::test]
async fn restart_abandons_the_saved_attempt() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step(
            "GET",
            "/connect/attempt_1",
            401,
            json!({"error":"unauthorized"}),
        ),
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step("GET", "/connect/attempt_1", 200, attempt("connected")),
        mint(),
    ]);
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    let mut events = Vec::new();
    h.relay()
        .connect(
            "github",
            ConnectOptions {
                restart: true,
                ..ConnectOptions::default()
            },
            |event| events.push(event),
        )
        .await
        .unwrap();
    assert_eq!(
        h.log()
            .matches("POST /v1/relay/github/connect HTTP")
            .count(),
        2
    );
    assert!(!events.iter().any(|event| matches!(event,
        Progress::Message { message } if message.starts_with("Resuming"))));
    h.finish();
}

#[tokio::test]
async fn retained_attempt_not_found_starts_fresh() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        step(
            "GET",
            "/connect/stale",
            404,
            json!({"error":"attempt_not_found"}),
        ),
        start(),
        step("GET", "/connect/attempt_1", 200, attempt("connected")),
        mint(),
    ]);
    h.write_journal(&json!({"sources":{"github":{"current":null,"ids":[],"attempt":{"attempt_id":"stale","expires_at":EXPIRY,"authorize_url":"https://github.com/apps/example-app/installations/new"}}}}));
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert_eq!(h.browser.load(Ordering::SeqCst), 1);
    h.finish();
}

#[tokio::test]
async fn add_repositories_reopens_browser_but_never_mints() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], true, true)),
        start(),
        step("GET", "/connect/attempt_1", 200, attempt("connected")),
    ]);
    h.record(ID);
    h.vault(true, true, false);
    h.relay()
        .connect(
            "github",
            ConnectOptions {
                rotate: false,
                add_repositories: true,
                restart: false,
            },
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(h.browser.load(Ordering::SeqCst), 1);
    assert!(!h.log().contains("/credentials"));
    h.finish();
}

#[tokio::test]
async fn missing_session_and_api_errors_are_plain_and_secret_free() {
    let mut no_session = Harness::new(vec![]);
    fs::remove_file(no_session.dir.path().join("machine.json")).unwrap();
    assert_eq!(
        no_session
            .relay()
            .status("github", |_| {})
            .await
            .unwrap_err()
            .to_string(),
        "Run `ck account login` first."
    );
    no_session.finish();
    for (code, body, message) in [
        (401,json!({"error":"unauthorized"}),"The machine token was refused. Retry with a fresh possession proof."),
        (403,json!({"error":"account_inactive"}),"Your CortexKit account is inactive."),
        (409,json!({"error":"credential_limit"}),"Your account has 4 live relay credentials. ck account will not revoke credentials it did not create."),
        (503,json!({"error":"consent_unavailable"}),"The account service is temporarily unavailable. Please try again shortly."),
         (404,json!({"error":"unknown_source","message":"That source is not supported yet."}),"This relay source is not supported yet."),
    ] {
        let mut h = Harness::new(vec![step("GET","/status",code,body)]);
        let error = h.relay().status("github", |_| {}).await.unwrap_err();
        assert_eq!(error.to_string(),message);
        h.assert_private(&format!("{error:?}"));
        h.finish();
    }
}

#[test]
fn cli_status_keeps_success_and_json_when_the_bus_is_unavailable() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], true, true)),
        step("GET", "/status", 200, status(&[ID], true, true)),
    ]);
    h.vault(true, true, false);
    let state_home = h.dir.path().join("xdg");
    let account = state_home.join("cortexkit/account");
    fs::create_dir_all(&account).unwrap();
    support::machine()
        .save(&account.join("machine.json"))
        .unwrap();
    write_journal(
        &account,
        &json!({"sources":{"github":{"current":ID,"ids":[ID]}}}),
    );
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command.args([
            "--relay-base-url",
            &h.base,
            "--base-url",
            &h.base,
            "relay",
            "status",
        ]);
        if json {
            command.arg("--json");
        }
        let output = command
            .env(platform::STATE_ENV, &state_home)
            .env("CK_AUTH_BIN", platform::vault_path(h.dir.path()))
            .env(
                "SUBC_CONNECTION_FILE",
                h.dir.path().join("absent.connection"),
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains('\u{2014}'));
        h.assert_private(&text);
        if json {
            let result: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(result["ok"], true);
            assert_eq!(result["outcome"]["state"], "connected");
            assert_eq!(result["outcome"]["live_credential_ids"], json!([ID]));
            assert_eq!(
                result["outcome"]["plexus"],
                json!({
                    "availability":"unavailable", "reason":"bus_unreachable",
                    "message":"Plexus status isn't available: the local bus could not be reached"
                })
            );
        } else {
            assert!(text.contains("Relay credential: recorded, present in the vault, and live\n"));
            assert!(text.contains("GitHub: connected (3 repositories)\n"));
            assert!(text
                .contains("Plexus status isn't available: the local bus could not be reached\n"));
        }
    }
    h.finish();
}

#[test]
fn cli_help_and_json_outcome_are_machine_readable() {
    let mut h = Harness::new(vec![step("GET", "/status", 200, status(&[ID], true, true))]);
    h.vault(true, true, false);
    let state_home = h.dir.path().join("xdg");
    let account = state_home.join("cortexkit/account");
    fs::create_dir_all(&account).unwrap();
    support::machine()
        .save(&account.join("machine.json"))
        .unwrap();
    write_journal(
        &account,
        &json!({"sources":{"github":{"current":ID,"ids":[ID]}}}),
    );
    let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--relay-base-url",
            &h.base,
            "--base-url",
            &h.base,
            "--no-browser",
            "relay",
            "connect",
            "github",
            "--json",
        ])
        .env(platform::STATE_ENV, state_home)
        .env("CK_AUTH_BIN", platform::vault_path(h.dir.path()))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["ok"], true);
    assert_eq!(result["outcome"]["state"], "already_connected");
    assert_eq!(result["outcome"]["repository_count"], 3);
    h.assert_private(&String::from_utf8_lossy(&output.stdout));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(ID));
    h.finish();
    for command in [
        vec!["relay", "--help"],
        vec!["relay", "connect", "--help"],
        vec!["relay", "status", "--help"],
        vec!["relay", "disconnect", "--help"],
    ] {
        let help = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(&command)
            .output()
            .unwrap();
        assert!(help.status.success());
        println!(
            "EXACT HELP: ck-account {}\n{}",
            command.join(" "),
            String::from_utf8_lossy(&help.stdout)
        );
    }
}

#[test]
fn cli_connect_prints_actual_sample_transcript_without_secrets() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step("GET", "/connect/attempt_1", 200, attempt("pending")),
        step("GET", "/connect/attempt_1", 200, attempt("connected")),
        mint(),
    ]);
    let state_home = h.dir.path().join("xdg");
    let account = state_home.join("cortexkit/account");
    fs::create_dir_all(&account).unwrap();
    support::machine()
        .save(&account.join("machine.json"))
        .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--relay-base-url",
            &h.base,
            "--base-url",
            &h.base,
            "--no-browser",
            "relay",
            "connect",
            "github",
        ])
        .env(platform::STATE_ENV, state_home)
        .env("CK_AUTH_BIN", platform::vault_path(h.dir.path()))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.ends_with("Connected GitHub: example-org (3 repositories)\n"));
    h.assert_private(&format!(
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    ));
    assert!(!stdout.contains(ID));
    println!("ACTUAL SAMPLE RUN: ck-account --no-browser relay connect github\n{stdout}");
    h.finish();
}

#[tokio::test]
async fn expired_recorded_attempt_starts_fresh() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step("GET", "/connect/attempt_1", 200, attempt("connected")),
        mint(),
    ]);
    h.write_journal(&json!({"sources":{"github":{"current":null,"ids":[],"attempt":{"attempt_id":"expired","expires_at":"1970-01-01T00:00:00.000Z","authorize_url":"https://github.com/apps/example-app/installations/new"}}}}));
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert_eq!(h.browser.load(Ordering::SeqCst), 1);
    assert!(!h.log().contains("GET /v1/relay/github/connect/expired"));
    h.finish();
}

#[tokio::test]
async fn failed_rollback_keeps_owned_id_for_disconnect_retry() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], true, false)),
        mint(),
        step(
            "DELETE",
            &format!("/credentials/{ID}"),
            503,
            json!({"error":"consent_unavailable"}),
        ),
        step("GET", "/status", 200, status(&[ID], true, false)),
        revoke(ID),
    ]);
    h.vault(false, false, true);
    let error = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Cleanup { .. }));
    assert!(error
        .to_string()
        .starts_with("ck-auth could not complete the vault operation."));
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
    h.relay().disconnect("github", |_| {}).await.unwrap();
    assert!(h.state()["sources"]["github"].is_null());
    h.assert_private(&format!("{error:?}"));
    h.finish();
}

#[tokio::test]
async fn unknown_source_refusal_on_delete_is_not_mistaken_for_absent_id() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], true, false)),
        step(
            "DELETE",
            &format!("/credentials/{ID}"),
            404,
            json!({"error":"unknown_source","message":"This source is not supported yet."}),
        ),
    ]);
    h.record_parent(ID, support::MACHINE_ID);
    assert_eq!(
        h.relay()
            .disconnect("github", |_| {})
            .await
            .unwrap_err()
            .to_string(),
        "This relay source is not supported yet."
    );
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
    h.finish();
}

#[tokio::test]
async fn malformed_required_fields_and_unsafe_urls_stop_before_mint() {
    let mut body = attempt("connected");
    body.as_object_mut().unwrap().remove("installations");
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        start(),
        step("GET", "/connect/attempt_1", 200, body),
    ]);
    assert!(matches!(
        h.relay()
            .connect("github", ConnectOptions::default(), |_| {})
            .await
            .unwrap_err(),
        Error::InvalidResponse
    ));
    assert!(!h.log().contains("/credentials"));
    h.finish();
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], false, false)),
        step(
            "POST",
            "/connect",
            201,
            json!({"attempt_id":"attempt_1","authorize_url":"https://attacker.invalid/install","expires_at":EXPIRY}),
        ),
    ]);
    assert!(matches!(
        h.relay()
            .connect("github", ConnectOptions::default(), |_| {})
            .await
            .unwrap_err(),
        Error::UnsafeUrl
    ));
    assert_eq!(h.browser.load(Ordering::SeqCst), 0);
    assert!(!h.log().contains("/credentials"));
    h.finish();
}

#[tokio::test]
async fn unbind_without_authoritative_generation_refuses_before_human_login() {
    let mut h = Harness::new(vec![step("GET", "/status", 200, status(&[], true, false))]);
    let error = h.relay().unbind(123, true, true).await.unwrap_err();
    assert!(error
        .to_string()
        .contains("server does not report the installation binding generation"));
    h.finish();
}

#[tokio::test]
async fn relay_parent_disconnect_revokes_journaled_legacy_and_forgets_it() {
    for code in [200, 404] {
        let mut remote = status(&[], true, false);
        remote["credentials"] = json!([
            child(ID, None, None),
            child("unjournaled_legacy", None, None),
        ]);
        let mut h = Harness::new(vec![
            step("GET", "/status", 200, remote),
            step(
                "DELETE",
                &format!("/credentials/{ID}"),
                code,
                if code == 200 {
                    json!({"revoked":true})
                } else {
                    json!({"error":"not_found"})
                },
            )
            .requires_current(ID),
        ]);
        h.record(ID);
        h.vault(true, true, false);
        h.relay().disconnect("github", |_| {}).await.unwrap();
        assert!(h.state()["sources"]["github"].is_null());
        assert!(h.log().contains("auth remove"));
        let requests = h.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[1],
            format!("DELETE {ROOT}/credentials/{ID} HTTP/1.1")
        );
        h.finish();
    }
}

#[tokio::test]
async fn relay_parent_disconnect_same_parent_404_clears() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], true, false)),
        step(
            "DELETE",
            &format!("/credentials/{ID}"),
            404,
            json!({"error":"credential_not_found"}),
        ),
    ]);
    h.record_parent(ID, support::MACHINE_ID);
    h.vault(true, true, false);
    h.relay().disconnect("github", |_| {}).await.unwrap();
    assert!(h.state()["sources"]["github"].is_null());
    assert!(h.log().contains("auth remove"));
    h.finish();
}

#[tokio::test]
async fn relay_parent_disconnect_listed_other_parent_is_not_deleted_and_cleans_ours() {
    let mut remote = status(&[OLD, ID], true, false);
    remote["credentials"][0]["parent_key_id"] = json!("older_machine_key");
    let mut h = Harness::new(vec![step("GET", "/status", 200, remote), revoke(ID)]);
    h.record_parent(OLD, "older_machine_key");
    let mut state = h.state();
    state["sources"]["github"]["ids"] = json!([OLD, ID]);
    state["sources"]["github"]["parent_key_ids"][ID] = json!(support::MACHINE_ID);
    h.write_journal(&state);
    h.vault(true, true, false);
    let error = h.relay().disconnect("github", |_| {}).await.unwrap_err();
    assert!(error.to_string().contains(OLD));
    assert!(matches!(error, Error::Refused { reason, .. } if reason == "credential_unconfirmed"));
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([OLD]));
    assert_eq!(
        h.state()["sources"]["github"]["parent_key_ids"],
        json!({OLD:"older_machine_key"})
    );
    assert_eq!(h.state()["sources"]["github"]["current"], OLD);
    assert!(!h.log().contains("auth remove"));
    h.finish();
}

#[tokio::test]
async fn relay_parent_mint_journals_parent_with_new_id() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], true, false)),
        mint(),
    ]);
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert_eq!(
        h.state()["sources"]["github"]["parent_key_ids"],
        json!({ID:support::MACHINE_ID})
    );
    assert!(h.state()["sources"]["github"].get("pending_mint").is_none());
    h.finish();
}

#[tokio::test]
async fn relay_defense_refusal_fields_do_not_echo_the_service() {
    for code in [403, 503] {
        for field in ["reason", "error"] {
            let mut body = vector_value("github-not-linked");
            body.as_object_mut().unwrap().remove("reason");
            body.as_object_mut().unwrap().remove("error");
            body[field] = json!("worker.account.jwt\u{1b}[2J");
            body["message"] = json!("Refused worker.account.jwt\r\ntry again\u{7}");
            let mut h = Harness::new(vec![step("GET", "/status", code, body)]);
            let error = h.relay().status("github", |_| {}).await.unwrap_err();
            let value = serde_json::to_value(&error).unwrap();
            assert_eq!(value["reason"], "relay_refused");
            assert_eq!(
                value["message"],
                "The webhook relay could not complete this operation."
            );
            assert!(!error.to_string().contains("worker.account.jwt"));
            assert!(!error.to_string().chars().any(char::is_control));
            h.finish();
        }
    }
}

#[test]
fn relay_defense_cli_refusal_text_and_json_are_safe() {
    for (field, code) in [("reason", 403), ("error", 503)] {
        for json_output in [false, true] {
            let mut body = vector_value("github-not-linked");
            for field in ["reason", "error", "message"] {
                body.as_object_mut().unwrap().remove(field);
            }
            body[field] = json!("worker.account.jwt\u{1b}[2J");
            let mut h = Harness::new(vec![step("GET", "/status", code, body)]);
            let state_home = h.dir.path().join("xdg");
            let account = state_home.join("cortexkit/account");
            fs::create_dir_all(&account).unwrap();
            support::machine()
                .save(&account.join("machine.json"))
                .unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
            command.args([
                "--relay-base-url",
                &h.base,
                "--base-url",
                &h.base,
                "relay",
                "status",
            ]);
            if json_output {
                command.arg("--json");
            }
            let output = command
                .env(platform::STATE_ENV, state_home)
                .env("CK_AUTH_BIN", platform::vault_path(h.dir.path()))
                .output()
                .unwrap();
            assert!(!output.status.success());
            let stdout = String::from_utf8(output.stdout).unwrap();
            let stderr = String::from_utf8(output.stderr).unwrap();
            for text in [&stdout, &stderr] {
                assert!(!text.contains("worker.account.jwt"));
                assert!(!text.contains('\u{1b}'));
            }
            assert!(stderr.contains("The webhook relay could not complete this operation."));
            if json_output {
                let value: Value = serde_json::from_str(&stdout).unwrap();
                assert_eq!(value["ok"], false);
                assert_eq!(value["error"]["reason"], "relay_refused");
                assert_eq!(value["message"], value["error"]["message"]);
                assert!(value["message"]
                    .as_str()
                    .unwrap()
                    .contains("The webhook relay could not complete this operation."));
            } else {
                assert!(stdout.is_empty());
            }
            h.finish();
        }
    }
}

#[tokio::test]
async fn relay_defense_attempt_refusal_fields_are_safe() {
    for state in ["refused", "expired"] {
        let mut body = vector_value(&format!("attempt-{state}"));
        body["attempt_id"] = json!("attempt_1");
        body["expires_at"] = json!(EXPIRY);
        body["reason"] = json!("worker.account.jwt\u{1b}[2J");
        body["message"] = json!("worker.account.jwt\nrefused");
        let mut h = Harness::new(vec![
            step("GET", "/status", 200, status(&[], false, false)),
            start(),
            step("GET", "/connect/attempt_1", 200, body),
        ]);
        let error = h
            .relay()
            .connect("github", ConnectOptions::default(), |_| {})
            .await
            .unwrap_err();
        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(
            value["reason"],
            if state == "expired" {
                "expired"
            } else {
                "relay_refused"
            }
        );
        assert!(!value.to_string().contains("worker.account.jwt"));
        assert!(!error.to_string().contains("worker.account.jwt"));
        h.finish();
    }
}

#[tokio::test]
async fn relay_defense_requires_public_grammar_and_uses_a_fixed_close_reason() {
    let unsafe_text = "remote\u{1b}[2J\r\n\t\u{7}\u{9b}";
    let mut body = vector_value("status");
    // Isolate escaping from legacy-credential attention in the full status vector.
    body["credentials"].as_array_mut().unwrap().truncate(1);
    body["credentials"][0]["id"] = json!(ID);
    body["credentials"][0]["parent_key_id"] = json!(support::MACHINE_ID);
    body["consumer"]["last_close"]["reason"] = json!(unsafe_text);
    let mut noisy_ids = body.clone();
    let mut noisy_login = body.clone();
    noisy_login["installations"][0]["account_login"] = json!(unsafe_text);
    noisy_ids["credentials"].as_array_mut().unwrap().push(child(
        unsafe_text,
        Some(support::MACHINE_ID),
        None,
    ));
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, body.clone()),
        step("GET", "/status", 200, noisy_ids),
        step("GET", "/status", 200, noisy_login),
    ]);
    h.record(ID);
    h.vault(true, true, false);
    let outcome = h.relay().status("github", |_| {}).await.unwrap();
    assert!(!serde_json::to_string(&outcome).unwrap().contains("remote"));
    assert!(matches!(
        h.relay().status("github", |_| {}).await,
        Err(Error::InvalidResponse)
    ));
    assert!(matches!(
        h.relay()
            .connect("github", ConnectOptions::default(), |_| {})
            .await,
        Err(Error::InvalidResponse)
    ));
    h.finish();
}

#[tokio::test]
async fn relay_defense_mint_refusals_preserve_reason_and_guidance() {
    for (code, reason, expected) in [
        (409, "credential_limit", "Your account has 4 live relay credentials. ck account will not revoke credentials it did not create."),
        (503, "exchange_disabled", "Credential issuance is disabled. Retry after the stated delay; no new login is needed."),
        (503, "relay_security_unavailable", "The relay security service is unavailable. Retry after the stated delay; no new login is needed."),
    ] {
        let mut body = vector_value("github-not-linked");
        body.as_object_mut().unwrap().remove("message");
        body.as_object_mut().unwrap().remove("reason");
        body["error"] = json!(reason);
        if code == 503 {
            body["message"] = json!(expected);
        }
        let mut h = Harness::new(vec![
            step("GET", "/status", 200, status(&[], true, false)),
            step("POST", "/credentials", code, body),
        ]);
        let error = h.relay().connect("github", ConnectOptions::default(), |_| {}).await.unwrap_err();
        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(value["reason"], reason);
        assert_eq!(value["message"], expected);
        assert_eq!(value["error"], if code == 503 { "retryable" } else { "refused" });
        assert!(h.state()["sources"]["github"].get("pending_mint").is_none());
        h.finish();
    }
}

#[tokio::test]
async fn relay_recovery_lost_committed_reply_is_revoked_before_next_mint() {
    let mut committed = recovery_status(true);
    committed["credentials"][0]["request_id"] = json!("<pending_request_id>");
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, recovery_status(false)),
        step("POST", "/credentials", 0, committed.clone()).with_pending_request(),
        step("GET", "/status", 200, committed).with_pending_request(),
        revoke(OLD).requires_owned(),
        mint(),
    ]);
    let error = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Transport | Error::InvalidResponse));
    let pending = h.state()["sources"]["github"]["pending_mint"].clone();
    assert_eq!(pending["parent_key_id"], support::MACHINE_ID);
    cortexkit_account_cli::machine::ulid(pending["request_id"].as_str().unwrap()).unwrap();
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
    assert_eq!(
        h.state()["sources"]["github"]["parent_key_ids"],
        json!({ID:support::MACHINE_ID})
    );
    assert!(h.state()["sources"]["github"].get("pending_mint").is_none());
    let requests = h.requests.lock().unwrap().clone();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("DELETE "))
            .collect::<Vec<_>>(),
        vec![&format!("DELETE {ROOT}/credentials/{OLD} HTTP/1.1")]
    );
    assert!(requests[3].starts_with("DELETE "));
    assert!(requests[4].starts_with("POST "));
    h.assert_private(&h.state().to_string());
    h.finish();
}

#[tokio::test]
async fn relay_defense_malformed_mint_keeps_indeterminate_journal() {
    let mut malformed = mint();
    malformed.body["credential"] = Value::Null;
    let mut unconfirmed = status(&[], true, false);
    unconfirmed["credentials"] = json!([child(ID, None, Some("<pending_request_id>"))]);
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[], true, false)),
        malformed,
        step("GET", "/status", 200, unconfirmed).with_pending_request(),
    ]);
    let error = h
        .relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(error, Error::InvalidResponse));
    assert_eq!(
        h.state()["sources"]["github"]["pending_mint"]["parent_key_id"],
        support::MACHINE_ID
    );
    let error = h.relay().disconnect("github", |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::Refused { reason, .. } if reason == "mint_unconfirmed"));
    assert!(!h.log().contains("DELETE"));
    h.finish();
}

#[tokio::test]
async fn ordinary_revoked_machine_refuses_without_prompt_rotation_or_human_fallback() {
    for code in ["machine_revoked", "machine_not_found"] {
        let mut h = Harness::new(vec![]);
        fs::write(
            h.dir.path().join("machine-refusal.json"),
            json!({"error":code}).to_string(),
        )
        .unwrap();
        let error = h.relay().status("github", |_| {}).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "This machine key is retired. Run `ck account login` to enroll a new key."
        );
        assert!(!h.log().contains("mint-signing-key"));
        assert!(!h.log().contains("remove"));
        h.finish();
    }
}

#[test]
fn cli_json_documents_machine_errors() {
    let mut h = Harness::new(vec![]);
    fs::write(
        h.dir.path().join("machine-refusal.json"),
        r#"{"error":"machine_revoked"}"#,
    )
    .unwrap();
    let state_home = h.dir.path().join("xdg");
    let account = state_home.join("cortexkit/account");
    fs::create_dir_all(&account).unwrap();
    support::machine()
        .save(&account.join("machine.json"))
        .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--relay-base-url",
            &h.base,
            "--base-url",
            &h.base,
            "relay",
            "status",
            "--json",
        ])
        .env(platform::STATE_ENV, state_home)
        .env("CK_AUTH_BIN", platform::vault_path(h.dir.path()))
        .output()
        .unwrap();
    assert!(!output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["error"], "machine");
    assert_eq!(
        result["error"]["message"],
        "This machine key is retired. Run `ck account login` to enroll a new key."
    );
    assert_eq!(result["message"], result["error"]["message"]);
    h.finish();
}

#[tokio::test]
async fn relay_recovery_lost_reply_without_child_clears_before_mint() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, recovery_status(false)),
        step("POST", "/credentials", 0, recovery_status(false)),
        step("GET", "/status", 200, recovery_status(false)),
        mint(),
    ]);
    assert!(matches!(
        h.relay()
            .connect("github", ConnectOptions::default(), |_| {})
            .await
            .unwrap_err(),
        Error::Transport | Error::InvalidResponse
    ));
    let pending = h.state()["sources"]["github"]["pending_mint"].clone();
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert!(h.state()["sources"]["github"].get("pending_mint").is_none());
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
    assert!(!h.log().contains("DELETE"));
    let requests = h.requests.lock().unwrap();
    let body: Value =
        serde_json::from_slice(&fs::read(h.dir.path().join("live-credentials.json")).unwrap())
            .unwrap();
    assert_eq!(body["credentials"].as_array().unwrap().len(), 2);
    assert_eq!(requests.len(), 4);
    assert!(pending["request_id"].is_string());
    drop(requests);
    h.finish();
}

async fn assert_ambiguous_pending(remote: Value, journal_parent: &str, message: &str) {
    for disconnect in [false, true] {
        let mut h = Harness::new(vec![step("GET", "/status", 200, remote.clone())]);
        let before = h.pending(journal_parent);
        let error = if disconnect {
            h.relay().disconnect("github", |_| {}).await.unwrap_err()
        } else {
            h.relay()
                .connect("github", ConnectOptions::default(), |_| {})
                .await
                .unwrap_err()
        };
        assert!(error.to_string().contains(message), "{error}");
        assert!(matches!(error, Error::Refused { reason, .. } if reason == "mint_unconfirmed"));
        assert_eq!(fs::read(h.dir.path().join("relay.json")).unwrap(), before);
        assert_eq!(h.requests.lock().unwrap().len(), 1);
        assert!(!h.log().contains("DELETE"));
        assert!(!h.log().contains("auth remove"));
        h.finish();
    }
}

#[tokio::test]
async fn relay_recovery_matching_request_other_parent_refuses() {
    let mut remote = recovery_status(true);
    remote["credentials"][0]["parent_key_id"] = json!("other_machine");
    assert_ambiguous_pending(remote, support::MACHINE_ID, "different parent machine key").await;
}

#[tokio::test]
async fn relay_recovery_matching_request_null_parent_refuses() {
    let mut remote = recovery_status(true);
    remote["credentials"][0]["parent_key_id"] = Value::Null;
    assert_ambiguous_pending(remote, support::MACHINE_ID, "null parent machine key").await;
}

#[tokio::test]
async fn relay_recovery_duplicate_request_refuses() {
    let mut remote = recovery_status(true);
    remote["credentials"].as_array_mut().unwrap().push(child(
        "duplicate_child",
        Some(support::MACHINE_ID),
        Some(LOST_REQUEST),
    ));
    assert_ambiguous_pending(remote, support::MACHINE_ID, "more than one child").await;
}

#[tokio::test]
async fn relay_recovery_reenrolled_machine_refuses() {
    let retired = "retired_machine_key";
    let mut remote = recovery_status(true);
    assert_ambiguous_pending(remote.clone(), retired, "different parent machine key").await;
    remote["credentials"][0]["parent_key_id"] = Value::Null;
    assert_ambiguous_pending(remote.clone(), retired, "null parent machine key").await;
    remote["credentials"][0]["parent_key_id"] = json!(retired);
    let mut duplicate = remote.clone();
    duplicate["credentials"].as_array_mut().unwrap().push(child(
        "duplicate_retired_child",
        Some(retired),
        Some(LOST_REQUEST),
    ));
    assert_ambiguous_pending(duplicate, retired, "more than one child").await;
    assert_ambiguous_pending(remote, retired, "re-enrolled").await;
}

#[tokio::test]
async fn relay_recovery_status_failure_preserves_pending() {
    for disconnect in [false, true] {
        let mut h = Harness::new(vec![step(
            "GET",
            "/status",
            503,
            json!({"error":"consent_unavailable"}),
        )]);
        let before = h.pending(support::MACHINE_ID);
        let error = if disconnect {
            h.relay().disconnect("github", |_| {}).await.unwrap_err()
        } else {
            h.relay()
                .connect("github", ConnectOptions::default(), |_| {})
                .await
                .unwrap_err()
        };
        assert!(
            matches!(error, Error::Retryable { reason, .. } if reason == "consent_unavailable")
        );
        assert_eq!(fs::read(h.dir.path().join("relay.json")).unwrap(), before);
        assert_eq!(h.requests.lock().unwrap().len(), 1);
        assert!(!h.log().contains("DELETE"));
        h.finish();
    }
}

#[tokio::test]
async fn relay_recovery_disconnect_resolves_committed_child() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, recovery_status(true)),
        revoke(OLD).requires_owned(),
    ]);
    h.pending(support::MACHINE_ID);
    h.vault(true, true, false);
    h.relay().disconnect("github", |_| {}).await.unwrap();
    assert!(h.state()["sources"]["github"].is_null());
    assert_eq!(h.requests.lock().unwrap().len(), 2);
    assert_eq!(h.log().matches("DELETE").count(), 1);
    assert!(h.log().find("DELETE").unwrap() < h.log().find("auth remove").unwrap());
    h.finish();
}

#[tokio::test]
async fn relay_recovery_disconnect_resolves_absent_child() {
    let mut h = Harness::new(vec![step("GET", "/status", 200, recovery_status(false))]);
    h.pending(support::MACHINE_ID);
    h.relay().disconnect("github", |_| {}).await.unwrap();
    assert!(h.state()["sources"]["github"].is_null());
    assert_eq!(h.requests.lock().unwrap().len(), 1);
    assert!(!h.log().contains("DELETE"));
    h.finish();
}

#[tokio::test]
async fn relay_recovery_adopts_unjournaled_child_on_disconnect() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, recovery_status(true)),
        revoke(OLD).requires_owned(),
    ]);
    h.relay().disconnect("github", |_| {}).await.unwrap();
    assert!(h.state()["sources"]["github"].is_null());
    assert_eq!(h.requests.lock().unwrap().len(), 2);
    assert_eq!(h.log().matches("DELETE").count(), 1);
    h.finish();
}

#[tokio::test]
async fn relay_recovery_adopts_unjournaled_child_for_connect_cleanup() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, recovery_status(true)),
        mint(),
        revoke(OLD).requires_owned().requires_current(ID),
    ]);
    h.relay()
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([ID]));
    assert_eq!(
        h.state()["sources"]["github"]["parent_key_ids"],
        json!({ID:support::MACHINE_ID})
    );
    assert_eq!(h.requests.lock().unwrap().len(), 3);
    assert_eq!(h.log().matches("DELETE").count(), 1);
    assert!(h.log().find("POST").unwrap() < h.log().find("DELETE").unwrap());
    h.finish();
}

#[tokio::test]
async fn relay_recovery_old_journal_absent_from_status_confirms_404() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, recovery_status(false)),
        step(
            "DELETE",
            &format!("/credentials/{OLD}"),
            404,
            json!({"error":"not_found"}),
        ),
    ]);
    h.record(OLD);
    h.relay().disconnect("github", |_| {}).await.unwrap();
    assert!(h.state()["sources"]["github"].is_null());
    assert_eq!(h.requests.lock().unwrap().len(), 2);
    h.finish();
}

#[tokio::test]
async fn relay_recovery_status_other_computers_are_informational() {
    let mut remote = status(&[ID], true, true);
    remote["credentials"].as_array_mut().unwrap().push(child(
        "another_child",
        Some("other_machine"),
        None,
    ));
    let mut h = Harness::new(vec![step("GET", "/status", 200, remote)]);
    h.record(ID);
    h.vault(true, true, false);
    let result = serde_json::to_value(h.relay().status("github", |_| {}).await.unwrap()).unwrap();
    assert_eq!(result["state"], "connected");
    assert_eq!(result["live_credential_ids"], json!([ID, "another_child"]));
    assert_eq!(result["this_computer_credential_ids"], json!([ID]));
    assert_eq!(
        result["other_computers_credential_ids"],
        json!(["another_child"])
    );
    assert_eq!(result["legacy_credential_ids"], json!([]));
    h.finish();
}

#[tokio::test]
async fn relay_recovery_status_reports_pending_without_resolving() {
    for live in [false, true] {
        let mut h = Harness::new(vec![step("GET", "/status", 200, recovery_status(live))]);
        let before = h.pending(support::MACHINE_ID);
        let outcome = h.relay().status("github", |_| {}).await.unwrap();
        assert!(outcome.message.contains(if live {
            "lost relay credential is live"
        } else {
            "no lost relay credential"
        }));
        assert!(outcome.message.contains("next connect or disconnect"));
        assert!(outcome.message.contains("removes"));
        assert_eq!(fs::read(h.dir.path().join("relay.json")).unwrap(), before);
        assert_eq!(h.requests.lock().unwrap().len(), 1);
        assert!(!h.log().contains("DELETE"));
        h.finish();
    }
}

#[tokio::test]
async fn relay_recovery_reenrolled_machine_without_child_clears_pending() {
    for disconnect in [false, true] {
        let mut steps = vec![step("GET", "/status", 200, recovery_status(false))];
        if !disconnect {
            steps.push(mint());
        }
        let mut h = Harness::new(steps);
        h.pending("retired_machine_key");
        if disconnect {
            h.relay().disconnect("github", |_| {}).await.unwrap();
            assert!(h.state()["sources"]["github"].is_null());
        } else {
            h.relay()
                .connect("github", ConnectOptions::default(), |_| {})
                .await
                .unwrap();
            let record = &h.state()["sources"]["github"];
            assert!(record.get("pending_mint").is_none());
            assert_eq!(record["current"], ID);
            assert_eq!(record["ids"], json!([ID]));
            assert_eq!(record["parent_key_ids"], json!({ID:support::MACHINE_ID}));
        }
        assert!(!h.log().contains("DELETE"));
        assert_eq!(
            h.requests.lock().unwrap().len(),
            if disconnect { 1 } else { 2 }
        );
        h.finish();
    }
}

#[tokio::test]
async fn relay_parent_status_legacy_guidance_depends_on_journal() {
    for (journaled, extra_unknown) in [(true, false), (false, false), (true, true)] {
        let mut remote = status(&[ID], true, true);
        remote["credentials"]
            .as_array_mut()
            .unwrap()
            .push(child(OLD, None, None));
        if extra_unknown {
            remote["credentials"]
                .as_array_mut()
                .unwrap()
                .push(child("unknown_legacy", None, None));
        }
        let mut h = Harness::new(vec![step("GET", "/status", 200, remote)]);
        h.record(ID);
        if journaled {
            let mut state = h.state();
            state["sources"]["github"]["ids"] = json!([ID, OLD]);
            h.write_journal(&state);
        }
        let before = fs::read(h.dir.path().join("relay.json")).unwrap();
        h.vault(true, true, false);
        let mut progress = Vec::new();
        let outcome = h
            .relay()
            .status("github", |event| progress.push(event))
            .await
            .unwrap();
        assert!(outcome.message.contains("predate"));
        if journaled {
            assert!(
                outcome.message.contains("disconnect or connect --rotate"),
                "{}",
                outcome.message
            );
            assert!(outcome.message.contains("removes"));
        }
        assert_eq!(
            outcome.message.contains("not removed automatically"),
            !journaled || extra_unknown
        );
        let value = serde_json::to_value(&outcome).unwrap();
        assert_eq!(value["state"], "needs_attention");
        assert_eq!(
            value["journaled_legacy_credential_ids"],
            if journaled { json!([OLD]) } else { json!([]) }
        );
        let legacy_line = progress
            .iter()
            .find_map(|event| match event {
                Progress::Message { message }
                    if message.starts_with("Relay credentials (legacy") =>
                {
                    Some(message)
                }
                _ => None,
            })
            .unwrap();
        assert!(legacy_line.contains(OLD));
        assert_eq!(
            legacy_line.contains("disconnect or connect --rotate"),
            journaled
        );
        assert_eq!(
            legacy_line.contains("not removed automatically"),
            !journaled || extra_unknown
        );
        assert_eq!(fs::read(h.dir.path().join("relay.json")).unwrap(), before);
        assert_eq!(h.requests.lock().unwrap().len(), 1);
        assert!(!h.log().contains("DELETE"));
        h.finish();
    }
}
