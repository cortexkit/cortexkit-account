//! A stand-in for the account service and for the device that scans the code. It keeps the state of
//! every request, because a run asks as often as its codes run out, and checks each request against
//! the documented routes.
//!
//! It has a clock of its own and tells the program with `x-test-passed-ms` how long an answer took,
//! so ten minutes pass at once.

#![allow(dead_code)]

use super::standin::{exactly, read_request, Request};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_account_cli::{
    device_transcript::{PairApprovalFingerprint, PairMetadata},
    machine,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io::Write,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

pub const MACHINE_KEY: &str = "01K000000000000000000000K1";
const CHALLENGE: &str = "01K000000000000000000000C1";
const COLLECT_CHALLENGE: &str = "01K000000000000000000000C2";
const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const LIFETIME_MS: u64 = 600_000;

pub fn b64(text: &str) -> String {
    URL_SAFE_NO_PAD.encode(text)
}

/// What the device does with the first message.
#[derive(Clone, Copy, PartialEq)]
pub enum Scan {
    Nobody,
    /// It took the request and never sends anything.
    Silent,
    Wrong,
    Right,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Says {
    Yes,
    No,
    /// No answer to the person's question reached this computer, only the end.
    Declines,
}

/// What follows the last message of the computer.
#[derive(Clone, PartialEq)]
pub enum Then {
    /// After this many questions of the computer.
    Approves(u32),
    NeverApproves,
    Declines,
    TakenBack,
}

#[derive(Clone)]
pub struct Plan {
    pub find: &'static str,
    pub expires_at_ms: u64,
    pub scan: Scan,
    pub says: Says,
    pub then: Then,
    pub account: String,
    pub works_at_ms: u64,
    /// The computer comes from another network and has to wait.
    pub waits: bool,
}

pub struct Add {
    plan: Plan,
    secret_sha256: String,
    body: String,
    pub opened_at: u64,
    m2: bool,
    m4: Option<String>,
    questions: u32,
    withdrawn: bool,
    joined: bool,
    registration: Option<String>,
}

/// Picks requests by their route and content.
pub type Which = Box<dyn Fn(&str, &Request) -> bool + Send>;

pub struct Service {
    pub plans: Vec<Plan>,
    pub account_name: Value,
    /// The service gives this answer instead, once for each entry. Status 0 lets one request pass.
    pub refusals: HashMap<&'static str, Vec<(u16, Value)>>,
    /// The answer of these routes gets lost, once for each entry.
    pub lost: Vec<&'static str>,
    /// A device takes the code that is on the screen while the next request is made.
    pub scanned_at_renewal: bool,
    pub adds: Vec<(String, Value)>,
    known: HashMap<String, Add>,
    now: u64,
    /// A request for which this says yes isn't handled and never gets an answer.
    pub hangs: Option<Which>,
    pub machine_public: String,
    pub x25519: String,
    pub ed25519: String,
    pub name: String,
    pub platform: &'static str,
    pub capabilities: Vec<String>,
    /// The account of the key, while it works.
    pub key_of: Option<String>,
    pub seen: Vec<(String, Request)>,
    pub peers: Vec<(String, SocketAddr)>,
    /// A sign-in of before, by its request id: the view that the service has of it.
    pub earlier: Option<Value>,
}

pub struct AddService {
    pub base: String,
    pub state: Arc<Mutex<Service>>,
    stopped: Arc<AtomicBool>,
    tasks: Vec<thread::JoinHandle<()>>,
}

impl AddService {
    pub fn new(service: Service) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        Self::serve(service, vec![listener], &format!("http://127.0.0.1:{port}"))
    }

    /// Reachable over IPv4 and IPv6 by one name, or `None` where this computer has only one.
    pub fn over_both_protocols(service: Service) -> Option<Self> {
        let four = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = four.local_addr().unwrap().port();
        let six = TcpListener::bind(("::1", port)).ok()?;
        let base = format!("http://localhost:{port}");
        Some(Self::serve(service, vec![four, six], &base))
    }

    fn serve(service: Service, listeners: Vec<TcpListener>, base: &str) -> Self {
        let state = Arc::new(Mutex::new(service));
        let stopped = Arc::new(AtomicBool::new(false));
        let tasks = listeners
            .into_iter()
            .map(|listener| {
                listener.set_nonblocking(true).unwrap();
                let (state, stopped) = (Arc::clone(&state), Arc::clone(&stopped));
                thread::spawn(move || loop {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let state = Arc::clone(&state);
                            thread::spawn(move || answer(stream, &state));
                        }
                        Err(_) if stopped.load(Ordering::SeqCst) => return,
                        Err(_) => thread::sleep(Duration::from_millis(2)),
                    }
                })
            })
            .collect();
        Self {
            base: base.into(),
            state,
            stopped,
            tasks,
        }
    }

    pub fn with<T>(&self, look: impl FnOnce(&mut Service) -> T) -> T {
        look(&mut self.state.lock().unwrap())
    }

    /// The routes that were asked, in order, with the request ids taken out.
    pub fn routes(&self) -> Vec<String> {
        self.with(|service| {
            service
                .seen
                .iter()
                .map(|(route, _)| route.clone())
                .collect()
        })
    }

    pub fn count(&self, route: &str) -> usize {
        self.routes().iter().filter(|seen| *seen == route).count()
    }

    /// The bodies that `route` got, as they came.
    pub fn bodies(&self, route: &str) -> Vec<String> {
        self.with(|service| {
            let of = service.seen.iter().filter(|(seen, _)| seen == route);
            of.map(|(_, request)| request.raw_body.clone()).collect()
        })
    }
}

impl Drop for AddService {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::SeqCst);
        for task in self.tasks.drain(..) {
            let _ = task.join();
        }
    }
}

struct Reply {
    status: u16,
    body: Value,
    passed_ms: u64,
}

fn ok(body: Value) -> Reply {
    Reply {
        status: 200,
        body,
        passed_ms: 0,
    }
}

fn refuse(status: u16, code: &str) -> Reply {
    Reply {
        status,
        body: json!({"error": code}),
        passed_ms: 0,
    }
}

fn answer(mut stream: TcpStream, state: &Mutex<Service>) {
    stream.set_nonblocking(false).unwrap();
    let peer = stream.local_addr().unwrap();
    let Some(request) = read_request(&mut stream) else {
        return;
    };
    let mut service = state.lock().unwrap();
    let (route, id) = route(&request);
    let copy = Request {
        method: request.method.clone(),
        path: request.path.clone(),
        query: request.query.clone(),
        headers: request.headers.clone(),
        body: request.body.clone(),
        raw_body: request.raw_body.clone(),
    };
    service.seen.push((route.clone(), copy));
    service.peers.push((route.clone(), peer));
    if service
        .hangs
        .as_ref()
        .is_some_and(|hangs| hangs(&route, &request))
    {
        drop(service);
        thread::sleep(Duration::from_secs(120));
        return;
    }
    let refusal = service
        .refusals
        .get_mut(route.as_str())
        .and_then(|list| (!list.is_empty()).then(|| list.remove(0)));
    let reply = match refusal {
        Some((status, mut body)) if status != 0 => Reply {
            status,
            body: {
                if body["request_id"] == "the asked one" {
                    body["request_id"] = json!(id);
                }
                body
            },
            passed_ms: 0,
        },
        _ => service.handle(&route, &id, &request),
    };
    service.now += reply.passed_ms;
    let lost = service.lost.iter().position(|lost| *lost == route);
    if let Some(at) = lost {
        // Everything happened, only its answer doesn't get through.
        service.lost.remove(at);
        return;
    }
    drop(service);
    let body = if reply.status == 204 {
        String::new()
    } else {
        reply.body.to_string()
    };
    let length = if reply.status == 204 {
        String::new()
    } else {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {} Reply\r\nx-test-passed-ms: {}\r\n{length}Connection: close\r\n\r\n{body}",
        reply.status, reply.passed_ms
    );
}

/// The route without its id, for example `GET /v1/adds/:id`.
fn route(request: &Request) -> (String, String) {
    let mut id = String::new();
    let path: Vec<&str> = request
        .path
        .split('/')
        .map(|part| {
            if machine::ulid(part).is_ok() {
                id = part.into();
                ":id"
            } else {
                part
            }
        })
        .collect();
    (format!("{} {}", request.method, path.join("/")), id)
}

fn jwt(claims: &Value) -> String {
    format!(
        "{}.{}.{}",
        b64(r#"{"alg":"EdDSA","kid":"test","typ":"JWT"}"#),
        b64(&claims.to_string()),
        b64("sealed-attestation")
    )
}

impl Service {
    pub fn new(plans: Vec<Plan>) -> Self {
        Self {
            plans,
            account_name: json!("olga@example.com"),
            refusals: HashMap::new(),
            lost: Vec::new(),
            scanned_at_renewal: false,
            adds: Vec::new(),
            known: HashMap::new(),
            now: 0,
            hangs: None,
            machine_public: String::new(),
            x25519: String::new(),
            ed25519: String::new(),
            name: String::new(),
            platform: machine::build_platform(),
            capabilities: vec!["device-approval-v1".into()],
            key_of: None,
            seen: Vec::new(),
            peers: Vec::new(),
            earlier: None,
        }
    }

    fn handle(&mut self, route: &str, id: &str, request: &Request) -> Reply {
        match route {
            "POST /v1/adds" => self.open(request),
            "POST /v1/adds/:id/address" => {
                assert!(request.raw_body.is_empty());
                match self.own(id, request) {
                    Some(_) => Reply {
                        status: 204,
                        body: Value::Null,
                        passed_ms: 0,
                    },
                    None => refuse(404, "add_not_found"),
                }
            }
            "GET /v1/adds/:id" => self.read(id, request),
            "POST /v1/adds/:id/messages" => self.message(id, request),
            "DELETE /v1/adds/:id" => {
                let Some(add) = self.own(id, request) else {
                    return refuse(404, "add_not_found");
                };
                add.withdrawn = true;
                Reply {
                    status: 204,
                    body: Value::Null,
                    passed_ms: 0,
                }
            }
            "POST /v1/device/pair/challenge" => self.pair_challenge(request.body()),
            "POST /v1/device/pair" => self.pair(request),
            "GET /v1/machine/enrollments/:id" => {
                if let Some(view) = self
                    .earlier
                    .as_ref()
                    .filter(|view| view["enrollment_id"] == id)
                {
                    return ok(json!({"enrollment": view, "retry_after_s": 1}));
                }
                let add = &self.known[id];
                assert!(add.joined);
                ok(json!({"enrollment": self.view(id), "retry_after_s": 1}))
            }
            "POST /v1/machine/enrollments/:id/proof/challenge" => ok(self.collect_challenge(id)),
            "POST /v1/machine/enrollments/:id/collect" => {
                assert_eq!(request.body()["challenge_id"], COLLECT_CHALLENGE);
                let account = self.view(id)["account"].as_str().unwrap().to_owned();
                self.key_of = Some(account);
                ok(
                    json!({"status": "active", "enrollment_id": id, "key_id": MACHINE_KEY,
                    "created_at_ms": 1_900_000_000_000_u64}),
                )
            }
            "POST /v1/machine/token/challenge" => {
                let Some(account) = &self.key_of else {
                    return refuse(401, "machine_revoked");
                };
                let sealed = json!({"purpose": "worker_token", "account": account,
                    "key_id": MACHINE_KEY, "aud": machine::ACCOUNT_AUD});
                ok(json!({
                    "challenge": format!("{}.{}", b64(&sealed.to_string()), URL_SAFE_NO_PAD.encode([2; 32])),
                    "expires_at_ms": 1_900_000_300_000_u64}))
            }
            "POST /v1/machine/token" => ok(json!({"jwt": "worker.account.jwt"})),
            "GET /v1/machine/account" => {
                let label = self.account_name.as_str().unwrap_or("1 passkey");
                let kind = if self.account_name.is_null() {
                    "passkey"
                } else {
                    "google"
                };
                ok(json!({"account_id": self.key_of, "created_at_ms": 1,
                    "methods": [{"kind": kind, "label": label}]}))
            }
            "GET /v1/machine/keys" => ok(json!({"keys": [{"key_id": MACHINE_KEY,
                "public_key": self.machine_public,
                "fingerprint": machine::hash(&machine::unhex(&self.machine_public, 32).unwrap()),
                "label": self.name, "created_at_ms": 1_900_000_000_000_u64,
                "last_used_at_ms": null, "revoked_at_ms": null}]})),
            "GET /v1/machine/deletion" => ok(json!({"deletion": null})),
            other => panic!("unexpected request {other}"),
        }
    }

    fn open(&mut self, request: &Request) -> Reply {
        assert_eq!(request.header("authorization"), None);
        let body = request.body();
        exactly(body, &["request_id", "secret_sha256", "m0"]);
        let id = body["request_id"].as_str().unwrap().to_owned();
        machine::ulid(&id).unwrap();
        machine::unhex(body["secret_sha256"].as_str().unwrap(), 32).unwrap();
        assert_eq!(body["m0"], b64(&format!("m0 {id}")), "as it was given");
        if let Some(add) = self.known.get(&id) {
            if add.body != request.raw_body {
                return refuse(409, "add_conflict");
            }
        } else {
            assert!(!self.plans.is_empty(), "one code more than the test plans");
            let plan = self.plans.remove(0);
            if self.scanned_at_renewal {
                for add in self.known.values_mut() {
                    add.plan.scan = Scan::Right;
                }
            }
            self.adds.push((id.clone(), body.clone()));
            self.known.insert(
                id.clone(),
                Add {
                    plan,
                    secret_sha256: body["secret_sha256"].as_str().unwrap().into(),
                    body: request.raw_body.clone(),
                    opened_at: self.now,
                    m2: false,
                    m4: None,
                    questions: 0,
                    withdrawn: false,
                    joined: false,
                    registration: None,
                },
            );
        }
        let plan = &self.known[&id].plan;
        Reply {
            status: 201,
            body: json!({"request_id": id, "find": plan.find, "state": "open",
                "expires_at_ms": plan.expires_at_ms.to_string()}),
            passed_ms: 0,
        }
    }

    /// The request, if the bearer is its own and it still lives.
    fn own(&mut self, id: &str, request: &Request) -> Option<&mut Add> {
        let bearer = request.bearer().expect("this route needs the bearer");
        let secret = machine::raw_secret(bearer).unwrap();
        let now = self.now;
        let add = self.known.get_mut(id)?;
        let approved = add.is_approved();
        let over = !approved && now - add.opened_at >= LIFETIME_MS;
        (add.secret_sha256 == machine::hash(&secret) && !over && !add.joined).then_some(add)
    }

    fn read(&mut self, id: &str, request: &Request) -> Reply {
        let query: HashMap<&str, u8> = request
            .query
            .as_deref()
            .unwrap()
            .split('&')
            .map(|pair| pair.split_once('=').unwrap())
            .map(|(name, value)| (name, value.parse().unwrap()))
            .collect();
        let (after, wait_s) = (query["after"], query.get("wait_s").copied().unwrap_or(0));
        assert!(wait_s <= 25 && query.len() <= 2);
        let (name, key) = (self.name.clone(), self.machine_public.clone());
        let account_name = self.account_name.clone();
        let Some(add) = self.own(id, request) else {
            return refuse(404, "add_not_found");
        };
        let plan = add.plan.clone();
        let mut messages = Vec::new();
        let mut state = if plan.scan == Scan::Nobody {
            "open"
        } else {
            "taken"
        };
        if plan.scan == Scan::Right || plan.scan == Scan::Wrong {
            let right = plan.scan == Scan::Right;
            messages.push((1, b64(if right { "right" } else { "wrong" })));
        }
        if add.m2 {
            match plan.says {
                Says::Yes => messages.push((3, b64("yes"))),
                Says::No => messages.push((3, b64("no"))),
                Says::Declines => state = "declined",
            }
        }
        if add.m4.is_some() && after == 4 {
            add.questions += 1;
            match &plan.then {
                Then::Approves(after) if add.questions > *after => state = "approved",
                Then::Declines => state = "declined",
                Then::TakenBack => state = "ended",
                _ => {}
            }
        }
        if add.withdrawn {
            state = "ended";
        }
        messages.retain(|(n, _)| *n > after);
        let news = !messages.is_empty() || !matches!(state, "open" | "taken");
        let mut body = json!({"request_id": id, "state": state,
            "expires_at_ms": plan.expires_at_ms.to_string(),
            "messages": messages.iter().map(|(n, body)| json!({"n": n, "body": body})).collect::<Vec<_>>()});
        if state == "approved" {
            body["add"] = json!({"account": plan.account, "account_name": account_name,
                "works_at_ms": plan.works_at_ms.to_string()});
            if !plan.waits {
                let fingerprint = machine::fingerprint(&key).unwrap();
                let bound = json!({"pair": true, "account": plan.account, "flow_id": id,
                    "jti": CHALLENGE, "key_fingerprint": fingerprint, "v": 1});
                body["add"]["enrollment_authorization"] =
                    json!(format!("ckma1.{}.{}", b64(&bound.to_string()), b64("seal")));
                body["add"]["attestation"] = json!(jwt(&json!({"account": plan.account,
                    "jti": CHALLENGE, "purpose": "machine_enroll", "flow": id,
                    "key_fingerprint": fingerprint, "replaces": null,
                    "label_hash": machine::label_hash(&name).unwrap()})));
            }
        }
        Reply {
            status: 200,
            body,
            passed_ms: if news { 0 } else { u64::from(wait_s) * 1000 },
        }
    }

    fn message(&mut self, id: &str, request: &Request) -> Reply {
        let body = request.body().clone();
        exactly(&body, &["n", "body"]);
        let Some(add) = self.own(id, request) else {
            return refuse(404, "add_not_found");
        };
        let sent = body["body"].as_str().unwrap();
        match body["n"].as_u64().unwrap() {
            2 => {
                assert_eq!(sent, b64(&format!("m2 {id}")));
                add.m2 = true;
            }
            4 => {
                assert!(add.m2, "a message comes only after the one before it");
                assert_eq!(sent, b64(&format!("m4 {id}")));
                if add.m4.as_deref().is_some_and(|before| before != sent) {
                    return refuse(409, "add_conflict");
                }
                add.m4 = Some(sent.into());
            }
            n => panic!("message {n} isn't this computer's"),
        }
        ok(json!({"n": body["n"]}))
    }

    fn fingerprint(&self) -> String {
        PairApprovalFingerprint::from_public_keys_hex(
            &self.machine_public,
            &self.x25519,
            &self.ed25519,
        )
        .unwrap()
        .to_hex()
    }

    fn pair_challenge(&mut self, body: &Value) -> Reply {
        assert_eq!(body["machine_ed25519_pubkey_hex"], self.machine_public);
        assert_eq!(body["platform"], self.platform);
        let id = flow_of(body);
        let account = self.known[&id].plan.account.clone();
        let metadata = PairMetadata {
            capabilities: Some(self.capabilities.clone()),
            name: self.name.clone(),
            platform: self.platform.into(),
            push_seal_pubkey_hex: None,
        }
        .sha256_hex();
        let ephemeral = "26e605ff9ac418a1edbd6078c71050c62f43316f70ae5e8c069b7e4f6134cc79";
        let fingerprint = self.fingerprint();
        ok(
            json!({"challenge_id": CHALLENGE, "account": account, "flow_id": id,
            "nonce": NONCE, "server_eph_x25519_pubkey": ephemeral,
            "expires_at_ms": "1900000300000", "pair_approval_fingerprint": fingerprint,
            "metadata_sha256": metadata, "transcript_body": self.transcript(&id, &account, &metadata)}),
        )
    }

    fn transcript(&self, id: &str, account: &str, metadata: &str) -> String {
        format!("account.cortexkit.io|{account}|{id}|{CHALLENGE}|{NONCE}|1900000300000|26e605ff9ac418a1edbd6078c71050c62f43316f70ae5e8c069b7e4f6134cc79|{}|{}|{}|{}|{metadata}",
            self.fingerprint(), self.machine_public, self.x25519, self.ed25519)
    }

    fn pair(&mut self, request: &Request) -> Reply {
        let body = request.body();
        let id = flow_of(body);
        let account = self.known[&id].plan.account.clone();
        let metadata = PairMetadata {
            capabilities: Some(self.capabilities.clone()),
            name: self.name.clone(),
            platform: self.platform.into(),
            push_seal_pubkey_hex: None,
        }
        .sha256_hex();
        let line = format!(
            "ck-pair-machine-v1|{}",
            self.transcript(&id, &account, &metadata)
        );
        let key = machine::unhex(&self.machine_public, 32)
            .unwrap()
            .try_into()
            .unwrap();
        let signature = machine::unhex(body["machine_sig_hex"].as_str().unwrap(), 64).unwrap();
        VerifyingKey::from_bytes(&key)
            .unwrap()
            .verify_strict(line.as_bytes(), &Signature::from_slice(&signature).unwrap())
            .unwrap();
        let add = self.known.get_mut(&id).unwrap();
        if add
            .registration
            .as_ref()
            .is_some_and(|sent| *sent != request.raw_body)
        {
            return refuse(401, "auth_failed");
        }
        add.registration = Some(request.raw_body.clone());
        add.joined = true;
        ok(json!({"status": "active", "enrollment": self.view(&id),
            "device_enrollment_token": "device-token", "machine_enrollment_token": "machine-token",
            "retry_after_s": 5}))
    }

    fn view(&self, id: &str) -> Value {
        let account = match &self.earlier {
            Some(view) if view["enrollment_id"] == id => return view.clone(),
            _ => &self.known[id].plan.account,
        };
        json!({"enrollment_id": id, "account": account, "roster": "pair",
            "device_id": self.x25519, "fingerprint": self.fingerprint(),
            "ed25519_pubkey_hex": self.ed25519, "x25519_pubkey_hex": self.x25519,
            "machine": {"key_id": MACHINE_KEY, "ed25519_pubkey_hex": self.machine_public},
            "device_name": self.name, "platform": self.platform, "signin_method": "device_add",
            "created_at_ms": "1900000000000", "activate_after_ms": "1900000000000",
            "state": "active", "state_version": "1", "installation_acknowledged": false,
            "access_ready": false, "automatic_hold": null, "predecessor": null,
            "projection_failure": null})
    }

    fn collect_challenge(&self, id: &str) -> Value {
        let view = self.view(id);
        let account = view["account"].as_str().unwrap();
        let fingerprint = self.fingerprint();
        json!({"purpose": "collect", "challenge_id": COLLECT_CHALLENGE, "nonce": NONCE,
            "expires_at_ms": "1900000300000", "account": account, "lifecycle_generation": "1",
            "enrollment_id": id, "enrollment_version": "1", "target_approval_generation": "1",
            "owner_generation": "1", "target_approval_fingerprint": fingerprint,
            "target_roster": "pair", "target_device_id": self.x25519,
            "ed25519_pubkey_hex": self.ed25519, "x25519_pubkey_hex": self.x25519,
            "machine": {"key_id": MACHINE_KEY, "ed25519_pubkey_hex": self.machine_public},
            "transcript": format!("cortexkit-machine-collect|v1|account.cortexkit.io|{account}|1|{id}|1|1|1|{fingerprint}|{COLLECT_CHALLENGE}|{NONCE}|1900000300000")})
    }

    /// Lets a computer that had to wait in.
    pub fn time_has_come(&mut self) {
        for add in self.known.values_mut() {
            add.plan.waits = false;
        }
    }

    /// The ten minutes of every request are over.
    pub fn expire(&mut self) {
        self.now += LIFETIME_MS;
    }

    /// Changes what happens after the last message, for every request there is.
    pub fn change_what_follows(&mut self, then: Then) {
        for add in self.known.values_mut() {
            add.plan.then = then.clone();
        }
    }

    /// When the service got each request, by its own clock.
    pub fn opened_at(&self) -> Vec<u64> {
        self.adds
            .iter()
            .map(|(id, _)| self.known[id].opened_at)
            .collect()
    }

    pub fn is_withdrawn(&self, at: usize) -> bool {
        self.known[&self.adds[at].0].withdrawn
    }

    pub fn has_joined(&self) -> bool {
        self.known.values().any(|add| add.joined)
    }
}

impl Add {
    fn is_approved(&self) -> bool {
        matches!(self.plan.then, Then::Approves(after) if self.m4.is_some() && self.questions >= after)
    }
}

fn flow_of(body: &Value) -> String {
    let authorization = body["enrollment_authorization"].as_str().unwrap();
    let payload = authorization.split('.').nth(1).unwrap();
    let payload: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    payload["flow_id"].as_str().unwrap().into()
}
