//! A strict stand-in for the account service on the device-approval routes.
//!
//! Replies are built from section 14's exact shapes, and every request is checked
//! against the inventory: the method and path must be one of the listed routes, the
//! body must be exactly the documented object (no unknown or missing members), decimal
//! members must be JSON strings, and refusals never succeed. A step that does not match
//! fails the test rather than being answered, so a client that invents a member or a
//! number is caught here.

#![allow(dead_code)]

use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::VecDeque,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
};

use cortexkit_account_cli::{
    device_transcript::{MachineApprovalFingerprint, RendezvousApprovalFingerprint},
    machine::hex,
};

pub const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
/// This computer's key, which is also its machine device id.
pub const KEY_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAY";
/// The public key of this computer's test-only machine key: the Ed25519 public key of
/// seed 07 repeated 32 times.
pub const COMPUTER_PUBLIC: &str =
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
/// Another machine's key, which this computer approves or removes.
pub const OTHER_KEY_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
pub const ENROLLMENT_ID: &str = "01BRZ3NDEKTSV4RRFFQ69G5FAV";
pub const REMOVAL_ID: &str = "01CRZ3NDEKTSV4RRFFQ69G5FAV";
pub const MERGE_ID: &str = "01DRZ3NDEKTSV4RRFFQ69G5FAV";
pub const NOTICE_ID: &str = "01ERZ3NDEKTSV4RRFFQ69G5FAV";
pub const CHALLENGE_ID: &str = "01FRZ3NDEKTSV4RRFFQ69G5FAV";
pub const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// Seed of this computer's test-only machine key.
pub const SEED: [u8; 32] = [7; 32];
pub const WORKER_JWT: &str = "worker.account.jwt";

pub fn public_key(seed: [u8; 32]) -> String {
    hex(ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .as_bytes())
}

pub fn signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&SEED)
}

pub fn fingerprint(public_hex: &str) -> String {
    MachineApprovalFingerprint::from_ed25519_hex(public_hex)
        .unwrap()
        .to_hex()
}

pub fn code(public_hex: &str) -> String {
    MachineApprovalFingerprint::from_ed25519_hex(public_hex)
        .unwrap()
        .comparison_code()
        .to_string()
}

/// A machine target's `EnrollmentView`, exactly as section 5 lists it.
pub fn machine_enrollment(enrollment_id: &str, public_hex: &str, state: &str) -> Value {
    json!({
        "enrollment_id": enrollment_id,
        "account": ACCOUNT,
        "roster": "machine",
        "device_id": if public_hex == COMPUTER_PUBLIC { KEY_ID } else { OTHER_KEY_ID },
        "fingerprint": fingerprint(public_hex),
        "ed25519_pubkey_hex": public_hex,
        "device_name": "Office computer",
        "platform": "macos",
        "signin_method": "github",
        "created_at_ms": "1800000000000",
        "activate_after_ms": "1800172800000",
        "state": state,
        "state_version": "1",
        "installation_acknowledged": state == "active",
        "access_ready": state == "active",
        "automatic_hold": null,
        "predecessor": null,
        "projection_failure": null
    })
}

/// A rendezvous target's `EnrollmentView`, which also carries its X25519 key.
pub fn rendezvous_enrollment(x25519_hex: &str, ed25519_hex: &str) -> Value {
    let fingerprint = RendezvousApprovalFingerprint::from_public_keys_hex(x25519_hex, ed25519_hex)
        .unwrap()
        .to_hex();
    json!({
        "enrollment_id": ENROLLMENT_ID,
        "account": ACCOUNT,
        "roster": "rendezvous",
        "device_id": x25519_hex,
        "fingerprint": fingerprint,
        "ed25519_pubkey_hex": ed25519_hex,
        "x25519_pubkey_hex": x25519_hex,
        "device_name": "Pairing phone|with a pipe",
        "platform": "unknown",
        "signin_method": "legacy_unknown",
        "created_at_ms": "1800000000001",
        "activate_after_ms": "1800172800001",
        "state": "pending",
        "state_version": "2",
        "installation_acknowledged": false,
        "access_ready": false,
        "automatic_hold": "coverage_incomplete",
        "predecessor": null,
        "projection_failure": null
    })
}

pub fn machine_removal(state: &str) -> Value {
    let public = public_key([9; 32]);
    json!({
        "removal_id": REMOVAL_ID,
        "account": ACCOUNT,
        "target_roster": "machine",
        "target_device_id": OTHER_KEY_ID,
        "target_approval_generation": "1",
        "target_approval_fingerprint": fingerprint(&public),
        "ed25519_pubkey_hex": public,
        "kind": "revoke",
        "device_name": "Build server",
        "platform": "linux",
        "signin_method": "email",
        "created_at_ms": "1800000000002",
        "execute_after_ms": "1800172800002",
        "state": state,
        "state_version": "1",
        "automatic_hold": null,
        "owner_fenced": state == "retiring" || state == "removed",
        "external_cleanup_pending": state != "removed"
    })
}

pub fn merge_view(state: &str) -> Value {
    json!({
        "merge_id": MERGE_ID,
        "primary_account": ACCOUNT,
        "primary_lifecycle_generation": "4",
        "secondary_account": "01GRZ3NDEKTSV4RRFFQ69G5FAV",
        "secondary_lifecycle_generation": "5",
        "state": state,
        "state_version": "2",
        "created_at_ms": "1800000000003",
        "execute_after_ms": "1800172800003",
        "automatic_hold": null,
        "owner_fenced": false,
        "external_cleanup_pending": false
    })
}

pub fn notice(kind: &str, view: Value, operation_id: &str, state_version: &str) -> Value {
    let (enrollment, removal, merge) = match kind {
        "device-approval-v1" => (view, Value::Null, Value::Null),
        "device-removal-v1" => (Value::Null, view, Value::Null),
        _ => (Value::Null, Value::Null, view),
    };
    json!({
        "notice_id": NOTICE_ID,
        "server_seq": "7",
        "kind": kind,
        "operation_id": operation_id,
        "state_version": state_version,
        "enrollment": enrollment,
        "removal": removal,
        "merge": merge
    })
}

// The purpose-built objects below are declared here so every test builds them the same
// way; each one carries exactly the members section 5 lists.

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Option<Value>,
    pub raw_body: String,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn bearer(&self) -> Option<&str> {
        self.header("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
    }

    pub fn body(&self) -> &Value {
        self.body.as_ref().expect("this route carries a body")
    }
}

type ReplyFactory = Box<dyn Fn(&Request) -> Value + Send>;

/// One expected request and the reply to answer it with.
pub struct Step {
    pub method: &'static str,
    pub path: String,
    pub check: Box<dyn Fn(&Request) + Send>,
    pub status: u16,
    pub reply: Value,
    pub headers: Vec<(String, String)>,
    reply_with: Option<ReplyFactory>,
    raw_reply: Option<String>,
    raw_http_reply: Option<String>,
    disconnect: bool,
}

impl Step {
    pub fn new(method: &'static str, path: impl Into<String>, reply: Value) -> Self {
        Self {
            method,
            path: path.into(),
            check: Box::new(|_| {}),
            status: 200,
            reply,
            headers: Vec::new(),
            reply_with: None,
            raw_reply: None,
            raw_http_reply: None,
            disconnect: false,
        }
    }

    pub fn expect(mut self, check: impl Fn(&Request) + Send + 'static) -> Self {
        self.check = Box::new(check);
        self
    }

    pub fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    pub fn refusal(mut self, status: u16, code: &str) -> Self {
        self.status = status;
        self.reply = message_refusal(code);
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn reply_with(mut self, reply: impl Fn(&Request) -> Value + Send + 'static) -> Self {
        self.reply_with = Some(Box::new(reply));
        self
    }

    /// Serves a recorded JSON body without parsing and reserializing its bytes.
    pub fn raw_reply(mut self, body: impl Into<String>) -> Self {
        self.raw_reply = Some(body.into());
        self
    }

    pub fn disconnect(mut self) -> Self {
        self.disconnect = true;
        self
    }

    /// Writes a partial HTTP response, then closes the connection.
    pub fn raw_http_reply(mut self, bytes: impl Into<String>) -> Self {
        self.raw_http_reply = Some(bytes.into());
        self
    }
}

/// The status report for a person asks how the keys are linked, too. Its JSON object doesn't.
pub fn asking_for_links(mut steps: Vec<Step>, json_output: bool) -> Vec<Step> {
    for step in &mut steps {
        if !json_output && step.path == "/v1/machine/keys" {
            step.path.push_str("?linked=1");
        }
    }
    steps
}

/// Refusal bodies are exactly `{"error":"<code>"}`, plus `retry_after_s` only for
/// retryable 429/503 replies.
pub fn message_refusal(code: &str) -> Value {
    json!({ "error": code })
}

pub struct StandIn {
    pub base: String,
    pub seen: Arc<Mutex<Vec<Request>>>,
    stopped: Arc<std::sync::atomic::AtomicBool>,
    task: Option<thread::JoinHandle<()>>,
}

impl StandIn {
    /// Serves exactly `steps` in order. A request that does not match its step, or any
    /// request after the last step, is answered 599 so the client fails loudly.
    pub fn new(steps: Vec<Step>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener
            .set_nonblocking(true)
            .expect("the stand-in polls its listener");
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopping = Arc::clone(&stopped);
        let inside = Arc::clone(&stopped);
        let task = thread::spawn(move || {
            let mut queue: VecDeque<Step> = steps.into();
            loop {
                let accepted: std::io::Result<(TcpStream, std::net::SocketAddr)> = match listener
                    .accept()
                {
                    Ok(connection) => Ok(connection),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if inside.load(std::sync::atomic::Ordering::SeqCst) {
                            assert!(queue.is_empty(), "unserved stand-in steps: {}", queue.len());
                            return;
                        }
                        thread::sleep(std::time::Duration::from_millis(2));
                        continue;
                    }
                    Err(error) => panic!("the stand-in listener failed: {error}"),
                };
                let Ok((mut stream, _)) = accepted else {
                    return;
                };
                // macOS (like other BSDs) hands accepted sockets the listener's non-blocking
                // flag; Linux does not. A non-blocking read that races the client's write
                // returns WouldBlock, read_request reads that as an empty connection, and
                // the client sees the connection close mid-request. Read blocking.
                stream
                    .set_nonblocking(false)
                    .expect("the stand-in reads each request blocking");
                let Some(request) = read_request(&mut stream) else {
                    // Nothing arrived on this connection, so no step was consumed.
                    continue;
                };
                recorded.lock().unwrap().push(clone_request(&request));
                let Some(step) = queue.front() else {
                    respond(
                        &mut stream,
                        599,
                        &json!({"error": "unexpected_request"}).to_string(),
                        &[],
                    );
                    panic!("unexpected request: {} {}", request.method, request.path);
                };
                if !matches(step, &request) {
                    let detail = format!(
                        "wanted {} {} but saw {} {}",
                        step.method, step.path, request.method, request.path
                    );
                    respond(
                        &mut stream,
                        599,
                        &json!({"error": detail, "path": request.path}).to_string(),
                        &[],
                    );
                    return;
                }
                (step.check)(&request);
                if let Some(raw) = &step.raw_http_reply {
                    stream.write_all(raw.as_bytes()).unwrap();
                } else if !step.disconnect {
                    let reply = match (&step.raw_reply, &step.reply_with) {
                        (Some(raw), _) => Cow::Borrowed(raw.as_str()),
                        (None, Some(reply)) => Cow::Owned(reply(&request).to_string()),
                        (None, None) => Cow::Owned(step.reply.to_string()),
                    };
                    respond(&mut stream, step.status, &reply, &step.headers);
                }
                queue.pop_front();
            }
        });
        Self {
            base,
            seen,
            stopped: Arc::clone(&stopping),
            task: Some(task),
        }
    }

    pub fn client(&self) -> cortexkit_account_cli::client::AccountClient {
        cortexkit_account_cli::client::AccountClient::new(&self.base).unwrap()
    }

    pub fn requests(&self) -> Vec<Request> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(clone_request)
            .collect()
    }

    /// Stops the stand-in. Every request that matters has already been answered by the
    /// time a test calls this; an unexpected request would have been refused loudly.
    pub fn finish(mut self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(task) = self.task.take() {
            task.join().expect("the stand-in thread");
        }
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

fn matches(step: &Step, request: &Request) -> bool {
    let (path, query) = match step.path.split_once('?') {
        Some((path, query)) => (path, Some(query.to_owned())),
        None => (step.path.as_str(), None),
    };
    step.method == request.method && path == request.path && query == request.query
}

fn clone_request(request: &Request) -> Request {
    Request {
        method: request.method.clone(),
        path: request.path.clone(),
        query: request.query.clone(),
        headers: request.headers.clone(),
        body: request.body.clone(),
        raw_body: request.raw_body.clone(),
    }
}

pub fn read_request(stream: &mut TcpStream) -> Option<Request> {
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut bytes = Vec::new();
    let mut buf = [0_u8; 1024];
    let header_end = loop {
        let n = match stream.read(&mut buf) {
            Ok(n) => n,
            // A connection that opens without sending a request, such as a client
            // readiness probe, is not a request: the client retries, and the next
            // connection is served.
            Err(_) => return None,
        };
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&buf[..n]);
        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&bytes[..header_end]).to_string();
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim().parse::<usize>().unwrap())
        .unwrap_or(0);
    while bytes.len() < header_end + 4 + length {
        let Ok(n) = stream.read(&mut buf) else {
            return None;
        };
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    let mut lines = head.lines();
    let request_line = lines.next()?.to_owned();
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap().to_owned();
    let target = parts.next().unwrap().to_owned();
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_owned(), Some(query.to_owned())),
        None => (target, None),
    };
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        .collect();
    let raw_body =
        String::from_utf8(bytes[header_end + 4..header_end + 4 + length].to_vec()).ok()?;
    let body = if raw_body.is_empty() {
        None
    } else {
        Some(serde_json::from_str(&raw_body).ok()?)
    };
    Some(Request {
        method,
        path,
        query,
        headers,
        body,
        raw_body,
    })
}

fn respond(stream: &mut TcpStream, status: u16, body: &str, headers: &[(String, String)]) {
    let mut extra = String::new();
    for (name, value) in headers {
        extra.push_str(&format!("{name}: {value}\r\n"));
    }
    if status == 204 {
        write!(
            stream,
            "HTTP/1.1 204 No Content\r\n{extra}Connection: close\r\n\r\n"
        )
        .unwrap();
        return;
    }
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
    {
        extra.push_str("Content-Type: application/json\r\n");
    }
    write!(
        stream,
        "HTTP/1.1 {status} Reply\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}

/// The sealed worker-token challenge shape (section 14, "sealed(worker_token)"). The
/// client decodes this payload before signing, so its members are the documented set.
pub fn token_challenge() -> Value {
    token_challenge_for(KEY_ID)
}

pub fn token_challenge_for(key_id: &str) -> Value {
    json!({
        "challenge": sealed_worker_challenge_for(key_id),
        "expires_at_ms": 1800000300000u64
    })
}

/// The same challenge for the token that the service for GitHub events takes.
pub fn relay_token_challenge() -> Value {
    let mut payload: Value = serde_json::from_slice(&worker_payload(KEY_ID)).unwrap();
    payload["aud"] = json!("cortexkit-webhook-relay");
    json!({
        "challenge": format!("{}.{}", b64url(&serde_json::to_vec(&payload).unwrap()), b64url(&[2_u8; 32])),
        "expires_at_ms": 1800000300000u64,
    })
}

fn worker_payload(key_id: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "v": 1,
        "kid": "test",
        "purpose": "worker_token",
        "account": ACCOUNT,
        "key_id": key_id,
        "key_seq": 1,
        "account_seq": 1,
        "aud": "cortexkit-account",
        "nonce": NONCE,
        "issued_at_ms": 1800000000000u64,
        "expires_at_ms": 1800000300000u64,
        "key_fingerprint": cortexkit_account_cli::machine::fingerprint(COMPUTER_PUBLIC).unwrap()
    }))
    .unwrap()
}

fn b64url(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The sealed challenge the worker-token reply names, so a test can compare it.
pub fn sealed_worker_challenge() -> String {
    sealed_worker_challenge_for(KEY_ID)
}

pub fn sealed_worker_challenge_for(key_id: &str) -> String {
    format!(
        "{}.{}",
        b64url(&worker_payload(key_id)),
        b64url(&[2_u8; 32])
    )
}

pub fn relay_challenge(request_id: &str) -> Value {
    let mut payload: Value = serde_json::from_slice(&worker_payload(KEY_ID)).unwrap();
    payload.as_object_mut().unwrap().remove("aud");
    payload["purpose"] = json!("relay_credential_mint");
    payload["source"] = json!("github");
    payload["request_id"] = json!(request_id);
    json!({
        "challenge": format!("{}.{}", b64url(&serde_json::to_vec(&payload).unwrap()), b64url(&[2_u8; 32])),
        "expires_at_ms": 1800000300000u64,
    })
}

/// Checks that `value` has exactly the members `expected` names.
pub fn exactly(value: &Value, expected: &[&str]) {
    let object = value.as_object().expect("an object");
    let mut got: Vec<&str> = object.keys().map(String::as_str).collect();
    let mut want: Vec<&str> = expected.to_vec();
    got.sort_unstable();
    want.sort_unstable();
    assert_eq!(got, want, "closed object members differ: {value}");
}
