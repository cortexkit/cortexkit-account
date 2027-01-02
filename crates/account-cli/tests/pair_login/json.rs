//! Replays the pair protocol through the executable, reading each event from a
//! pipe with stdin still open. In particular, the browser redirect is sent only
//! after the parent has seen both the link and the sign-in wait event.

#[path = "account_key.rs"]
mod account_key;
#[path = "connect.rs"]
mod connect;
#[path = "cooldown.rs"]
mod cooldown;
#[path = "copied.rs"]
mod copied;
#[path = "deleted.rs"]
mod deleted;
#[path = "finish.rs"]
mod finish;
#[path = "halves.rs"]
mod halves;
#[path = "interactive.rs"]
mod interactive;
#[path = "offer.rs"]
mod offer;
#[path = "permissions.rs"]
mod permissions;
#[path = "resume.rs"]
mod resume;
#[path = "sign_in.rs"]
mod sign_in;
#[path = "signed_in.rs"]
mod signed_in;
#[path = "start_again.rs"]
mod start_again;

use super::{body, flow, run_dir, seed, Replay, Run, MACHINE_KEY_ID};
use crate::causes::{assert_declared, with_cause as caused};
use crate::support::{
    platform, read_http,
    standin::{StandIn, Step},
    test_platform,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_account_cli::{
    deletion,
    device_transcript::PairMetadata,
    enrollment_state::{self, PairPending, PairRegistration, Pending},
    machine::{self, hex, Machine},
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpStream},
    path::PathBuf,
    process::{Child, Command, Output, Stdio},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const ACCOUNT: &str = "01K00000000000000000000F02";
const GITHUB_LOGIN: &str = "pair-vector";
const CODE: &str = "6240-0849-9931";
const PHRASE: &str = "0123-4567-89ab";
/// The two secrets of an app's sign-in: the signature of its token, and its context.
const APP_TOKEN_SIGNATURE: &str = "YXBwLXRva2VuLXNpZ25hdHVyZQ";
const SIGNIN_CONTEXT: &str = "YXBwLXNpZ25pbi1jb250ZXh0.c2VhbA";
/// The part of the recorded copy that identifies the computer. Only the account service gets it.
const COPY_ID: &str = "5fe2c0cc4b013abf7e4901c328829eb1";

/// The account token of an app's sign-in, in the shape the service issues.
fn app_token(account: &str) -> String {
    let claims = json!({"account_id": account, "iss": "https://account.cortexkit.io",
        "aud": "cortexkit", "sub": account, "iat": 1_800_000_000, "exp": 1_800_000_900,
        "jti": "00000000-0000-4000-8000-000000000000"});
    format!(
        "{}.{}.{APP_TOKEN_SIGNATURE}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"test","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

/// The line an app writes, with a token of `token_account`.
fn app_line(account: &str, token_account: &str) -> String {
    let line = json!({"account": account, "account_jwt": app_token(token_account),
        "signin_context": SIGNIN_CONTEXT});
    format!("{line}\n")
}

fn assert_no_app_secret(text: &str) {
    for secret in [APP_TOKEN_SIGNATURE, SIGNIN_CONTEXT] {
        assert!(!text.contains(secret), "app sign-in secret leaked");
    }
}

fn assert_no_copy(text: &str) {
    assert!(!text.to_lowercase().contains(COPY_ID), "{text}");
}

fn refused(code: &str, message: &str) -> Value {
    json!({"event": "refused", "code": code, "message": message})
}

fn code_event() -> Value {
    json!({"event": "code", "code": CODE, "sensitive": true})
}

fn approval_wait() -> Value {
    json!({"event": "waiting", "for": "approval"})
}

fn done() -> Value {
    json!({"event": "done", "account": ACCOUNT})
}

fn s<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap()
}

struct Stream {
    child: Child,
    lines: mpsc::Receiver<String>,
}

impl Stream {
    /// Writes to the program's stdin and leaves it open, as an app does.
    fn write(&mut self, input: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        stdin.flush().unwrap();
    }

    fn start(command: &mut Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let (send, lines) = mpsc::channel();
        thread::spawn(move || loop {
            let mut line = String::new();
            if stdout.read_line(&mut line).unwrap() == 0 || send.send(line).is_err() {
                break;
            }
        });
        Self { child, lines }
    }

    fn expect(&self, expected: Value) {
        // A real approval poll can take up to 72 seconds including jitter.
        let event = s(&expected, "event");
        let line = self
            .lines
            .recv_timeout(Duration::from_secs(100))
            .unwrap_or_else(|error| {
                panic!("expected stream event {event}: {error}");
            });
        assert!(line.ends_with('\n'));
        assert_no_app_secret(&line);
        assert_no_copy(&line);
        let actual: Value = serde_json::from_str(&line).unwrap();
        assert_declared(&actual);
        if expected["sensitive"] == true {
            assert!(actual == expected, "stream event {event} did not match");
        } else {
            assert_eq!(actual, expected);
        }
    }

    fn finish(&mut self, tail: Vec<Value>, status: i32) {
        for expected in tail {
            self.expect(expected);
        }
        assert_eq!(
            self.lines.recv_timeout(Duration::from_secs(10)),
            Err(mpsc::RecvTimeoutError::Disconnected),
            "stdout must end after the final event"
        );
        assert_eq!(self.child.wait().unwrap().code(), Some(status));
        let mut stderr = String::new();
        std::io::Read::read_to_string(&mut self.child.stderr.take().unwrap(), &mut stderr).unwrap();
        assert!(!stderr.contains(CODE));
        assert!(!stderr.contains(PHRASE));
        assert_no_app_secret(&stderr);
        assert_no_copy(&stderr);
    }
}

/// What the program printed and how it ended. One that never ends is stopped and fails the test.
fn finished(mut child: Child) -> Output {
    fn read(mut pipe: impl std::io::Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes).unwrap();
            bytes
        })
    }
    drop(child.stdin.take());
    let stdout = read(child.stdout.take().unwrap());
    let stderr = read(child.stderr.take().unwrap());
    let status = wait_for_exit(&mut child);
    Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

fn wait_for_exit(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(100);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the program never ended");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// `Command::output` for a run that could wait for ever if it is wrong.
fn output_of(command: &mut Command) -> Output {
    finished(
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct PairReplay {
    replay: Replay,
    run: Run,
    ck: PathBuf,
    method: &'static str,
    /// The method that the program asks the service for, if the person then signs in with
    /// `method` instead. The program doesn't get a `--method` for it.
    asked_method: Option<&'static str>,
    /// The sign-in brings no result, so the service hears nothing after its start.
    ends_before_a_result: bool,
    /// The method the registration reply and later views name, if not `method`.
    view_method: Option<&'static str>,
    /// The registration reply is for a request that is active already.
    active: bool,
    /// The vault id of the recorded computer's key.
    key_id: &'static str,
    /// What an app writes to stdin, for a run with `--signed-in`.
    app_input: Option<String>,
    /// The `CK-Device-Copy` header that the request for the challenge must have.
    copy: Option<String>,
}

impl PairReplay {
    fn new() -> Self {
        Self::with_method("github")
    }

    fn with_method(method: &'static str) -> Self {
        let replay = Replay {
            flow: flow(),
            mode: "enforced",
        };
        let run = run_dir();
        let ck = platform::native_vault(
            run._dir.path(),
            json!({
                "mode": "pair-login",
                "seed": replay.computer()["machine_ed25519_seed_hex"]
            }),
        );
        fs::write(
            run._dir.path().join("key-present"),
            json!([MACHINE_KEY_ID]).to_string(),
        )
        .unwrap();
        Self {
            replay,
            run,
            ck,
            method,
            asked_method: None,
            ends_before_a_result: false,
            view_method: None,
            active: false,
            key_id: MACHINE_KEY_ID,
            app_input: None,
            copy: None,
        }
    }

    /// Runs `command` and, with `--signed-in`, hands it the app's sign-in.
    fn stream(&self, mut command: Command) -> Stream {
        let mut stream = Stream::start(&mut command);
        if let Some(input) = &self.app_input {
            stream.write(input);
        }
        stream
    }

    /// The service lets this computer join as the first one of the account.
    fn first_step(&self) -> Step {
        let completed = self.replay.completed();
        let request = json!({
            "signin_context": SIGNIN_CONTEXT,
            "ed25519_pubkey_hex": self.replay.computer()["device"]["machine_ed25519_hex"],
            "label": self.replay.computer()["name"],
            "platform": test_platform()
        });
        Step::new(
            "POST",
            "/v1/machine/enroll/first",
            json!({
                "enrollment_authorization": completed.authorization.as_str(),
                "attestation": completed.attestation.as_str()
            }),
        )
        .expect(move |req| {
            assert!(
                req.body() == &request,
                "unexpected first-computer request body"
            );
            assert!(
                req.bearer() == Some(app_token(ACCOUNT).as_str()),
                "unexpected app bearer token"
            );
        })
    }

    fn script_path(&self) -> PathBuf {
        self.run._dir.path().join("callosum-steps.json")
    }

    fn command(&self, base: &str, steps: Vec<Value>, expected_account: Option<&str>) -> Command {
        let mut command = self.pair_command(base, steps, expected_account);
        command.arg("--json");
        command
    }

    fn pair_command(
        &self,
        base: &str,
        steps: Vec<Value>,
        expected_account: Option<&str>,
    ) -> Command {
        fs::write(self.script_path(), json!(steps).to_string()).unwrap();
        let mut command = self.cli(base);
        command
            .args(["login", "--pair"])
            .env(
                "CK_ACCOUNT_TEST_SYSTEM_NAME",
                s(self.replay.computer(), "name"),
            )
            .env("CK_AUTH_BIN", &self.ck)
            .env("CK_BIN", &self.ck);
        if let Some(expected) = expected_account {
            command.args(["--account", expected]);
        }
        if self.asked_method.is_none() && self.method != "github" {
            command.args(["--method", self.method]);
        }
        if self.app_input.is_some() {
            command.arg("--signed-in");
        }
        command
    }

    fn cli(&self, base: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command
            .args(["--base-url", base])
            .env(platform::STATE_ENV, self.run._dir.path())
            .env("CK_AUTH_BIN", &self.ck)
            .env("CK_BIN", &self.ck)
            // The tests of the listener check the ten seconds with a clock that they move.
            .env("CK_ACCOUNT_TEST_HOLD_RESULT_MS", "0");
        command
    }

    fn finish_script(&self) {
        assert!(
            fs::read_to_string(self.script_path()).unwrap() == "[]",
            "helper script not exhausted"
        );
    }

    fn challenge(&self) -> Value {
        let mut challenge = body(self.replay.case("pair challenge"), "reply");
        // The recording came from a Mac. For the other platforms only the metadata
        // hash changes, which also changes the vault proof bound to that hash.
        let metadata = PairMetadata {
            capabilities: Some(vec!["device-approval-v1".into()]),
            name: s(self.replay.computer(), "name").into(),
            platform: test_platform().into(),
            push_seal_pubkey_hex: None,
        };
        let hash = metadata.sha256_hex();
        let original = s(&challenge, "metadata_sha256");
        challenge["transcript_body"] =
            json!(s(&challenge, "transcript_body").replace(original, &hash));
        challenge["metadata_sha256"] = json!(hash);
        challenge
    }

    fn challenge_step(&self, reply: Value) -> Step {
        let mut request = body(self.replay.case("pair challenge"), "request");
        request["platform"] = json!(test_platform());
        let copy = self.copy.clone();
        Step::new("POST", "/v1/device/pair/challenge", reply).expect(move |req| {
            assert_eq!(req.body(), &request);
            assert_eq!(req.header("CK-Device-Copy"), copy.as_deref());
        })
    }

    fn key(&self) -> SigningKey {
        seed(s(self.replay.computer(), "machine_ed25519_seed_hex"))
    }

    fn pair_step(&self) -> Step {
        let mut request = body(self.replay.case("pair"), "request");
        if test_platform() != "macos" {
            let transcript = format!(
                "ck-pair-machine-v1|{}",
                s(&self.challenge(), "transcript_body")
            );
            request["machine_sig_hex"] =
                json!(hex(&self.key().sign(transcript.as_bytes()).to_bytes()));
        }
        Step::new("POST", "/v1/device/pair", self.registered()).expect(move |req| {
            assert_eq!(req.body(), &request);
            assert_eq!(req.header("CK-Device-Copy"), None);
        })
    }

    fn registered(&self) -> Value {
        let mut registered = self.replay.registered();
        if self.active {
            registered["status"] = json!("active");
            registered["enrollment"] = self.active_view();
        }
        self.adapt_enrollment(&mut registered["enrollment"]);
        registered
    }

    fn adapt_enrollment(&self, view: &mut Value) {
        view["platform"] = json!(test_platform());
        view["signin_method"] = json!(self.view_method.unwrap_or(self.method));
    }

    fn handoff(&self) -> Value {
        let registered = self.registered();
        json!({
            "status": registered["status"],
            "enrollment": registered["enrollment"],
            "device_enrollment_token": registered["device_enrollment_token"],
            "challenge_id": self.challenge()["challenge_id"]
        })
    }

    fn material(&self, base: &str) -> Value {
        let request = body(self.replay.case("pair challenge"), "request");
        step(
            "material",
            json!({"machine_key_id": self.key_id}),
            json!({
                "x25519_pubkey_hex": request["x25519_pubkey_hex"],
                "ed25519_pubkey_hex": request["ed25519_pubkey_hex"],
                "platform": test_platform(),
                "capabilities": request["capabilities"],
                "rendezvous_url": base
            }),
        )
    }

    fn proofs(&self) -> Value {
        let challenge = self.challenge();
        let request = body(self.replay.case("pair"), "request");
        step(
            "proofs",
            json!({
                "account": challenge["account"],
                "flow_id": challenge["flow_id"],
                "challenge_id": challenge["challenge_id"],
                "nonce": challenge["nonce"],
                "expires_at_ms": challenge["expires_at_ms"],
                "server_eph_x25519_pubkey": challenge["server_eph_x25519_pubkey"],
                "pair_approval_fingerprint": challenge["pair_approval_fingerprint"],
                "metadata_sha256": challenge["metadata_sha256"],
                "machine_key_id": self.key_id,
                "machine_ed25519_pubkey_hex": self.replay.computer()["device"]["machine_ed25519_hex"],
                "name": self.replay.computer()["name"]
            }),
            json!({
                "device_ed25519_sig_hex": request["device_ed25519_sig_hex"],
                "device_x25519_proof_hex": request["device_x25519_proof_hex"]
            }),
        )
    }

    fn adopt(&self) -> Value {
        step(
            "adopt",
            self.handoff(),
            json!({
                "enrollment_id": self.registered()["enrollment"]["enrollment_id"], "already_saved": false
            }),
        )
    }

    fn status(&self, state: &str) -> Value {
        let view = self.registered()["enrollment"].clone();
        step(
            "status",
            Value::Null,
            json!({"state": state,
                "enrollment_id": view["enrollment_id"],
                "account": view["account"]
            }),
        )
    }

    fn cancel_own(&self) -> Value {
        cancel_request(&self.registered()["enrollment"]["enrollment_id"])
    }

    fn poll(&self, view: Value) -> Step {
        let bearer = format!(
            "Bearer {}",
            s(&self.registered(), "machine_enrollment_token")
        );
        Step::new(
            "GET",
            format!("/v1/machine/enrollments/{}", s(&view, "enrollment_id")),
            json!({"enrollment": view, "retry_after_s": 1}),
        )
        .expect(move |req| assert_eq!(req.header("authorization"), Some(bearer.as_str())))
    }

    fn pending_poll(&self) -> Step {
        self.poll(self.registered()["enrollment"].clone())
    }

    fn collect_steps(&self) -> [Step; 3] {
        [
            self.poll(self.active_view()),
            self.recorded_post("after approval: machine collect challenge"),
            self.recorded_post("after approval: machine collect"),
        ]
    }

    fn active_view(&self) -> Value {
        let mut active = body(
            self.replay.case("status after both halves collected"),
            "reply",
        )["enrollment"]
            .clone();
        self.adapt_enrollment(&mut active);
        active
    }

    fn recorded_post(&self, name: &str) -> Step {
        let case = self.replay.case(name);
        let body = body(case, "request");
        let bearer = s(&case["request"], "authorization").to_owned();
        assert_eq!(case["request"]["method"], "POST");
        Step::new("POST", s(&case["request"], "path"), Value::Null)
            .status(case["reply"]["status"].as_u64().unwrap() as u16)
            .raw_reply(s(&case["reply"], "body"))
            .expect(move |req| {
                assert_eq!(req.body(), &body);
                assert_eq!(req.header("authorization"), Some(bearer.as_str()));
            })
    }

    fn store_pending(&self, account_origin: &str) {
        let registered = self.registered();
        let view = &registered["enrollment"];
        let public = s(&view["machine"], "ed25519_pubkey_hex");
        Machine {
            account: ACCOUNT.into(),
            key_id: None,
            public_key_hex: public.into(),
            label: s(view, "device_name").into(),
            vault_key_id: Some(MACHINE_KEY_ID.into()),
            enrollment_jti: None,
            signin_method: Some("github".into()),
        }
        .save(&self.run.paths.machine)
        .unwrap();
        enrollment_state::save_loaded(
            &self.run.paths.enrollment,
            &Pending {
                service_origin: Some(account_origin.into()),
                loaded: None,
                write_id: None,
                account: ACCOUNT.into(),
                device_id: s(view, "enrollment_id").into(),
                target_machine_key_id: Some(s(&view["machine"], "key_id").into()),
                ed25519_pubkey_hex: public.into(),
                approval_fingerprint: s(view, "fingerprint").into(),
                enrollment_token: Zeroizing::new(s(&registered, "machine_enrollment_token").into()),
                token_expires_at_ms: Some(
                    machine::now_ms()
                        + cortexkit_account_cli::approval::ENROLLMENT_TOKEN_LIFETIME_MS,
                ),
                pair: Some(PairPending {
                    x25519_pubkey_hex: s(view, "x25519_pubkey_hex").into(),
                    ed25519_pubkey_hex: s(view, "ed25519_pubkey_hex").into(),
                    handoff: Some(Zeroizing::new(self.handoff().to_string())),
                    vault_collected: false,
                    collect_sent: false,
                    collected_key_id: None,
                    registration_id: None,
                }),
            },
        )
        .unwrap();
    }
}

fn step(name: &str, input: Value, reply: Value) -> Value {
    json!({"step": name, "input": input, "reply": reply, "exit": 0})
}

/// Connected Devices has nothing to say about a copy of this computer. It is asked right before
/// each challenge of a new pair.
fn no_copy() -> Value {
    step("copy", Value::Null, json!({}))
}

fn cancel() -> Value {
    step("cancel", Value::Null, json!({}))
}

/// The join of `request` is stopped, and no other one.
fn cancel_request(request: &Value) -> Value {
    let mut step = cancel();
    step["enrollment"] = request.clone();
    step
}

/// Connected Devices has at most keys for a request that the account never answered, so they are
/// dropped.
fn drops_keys() -> Vec<Value> {
    vec![
        step("status", Value::Null, json!({"state": "none"})),
        cancel(),
    ]
}

fn join_error(name: &str, input: Value, exit: i32, code: &str, message: &str) -> Value {
    json!({"step": name, "input": input, "exit": exit,
        "reply": {"error": {"code": code, "message": message}}})
}

const STARTING_NOTICE: &str =
    "Connected Devices is still starting on this computer. Waiting for up to a minute.";

fn material_error(replay: &PairReplay, exit: i32, reason: &str) -> Value {
    let mut step = join_error(
        "material",
        json!({"machine_key_id": replay.key_id}),
        exit,
        "fed_target_unavailable",
        "fixture message",
    );
    step["reply"]["error"]["detail"] = json!({"reason": reason});
    step
}

fn starting_refusal() -> Value {
    caused(
        refused(
            "connected_devices_unavailable",
            "Connected Devices is not available right now (fed_target_unavailable): It may still be starting. Try again in a minute.",
        ),
        "connected_devices_unavailable",
        "wait",
        None,
    )
}

fn assert_no_pair_files(replay: &PairReplay) {
    assert!(!replay.run.paths.machine.exists());
    assert!(!replay.run.paths.enrollment.exists());
    assert!(!replay.run.registration.exists());
}

fn approval_url(base: &str, flow_id: &str, open_token: &str) -> String {
    format!("{base}/v1/machine/enroll?flow_id={flow_id}&open_token={open_token}")
}

/// What the start request of a sign-in must ask for.
#[derive(Clone, Copy)]
struct Asked {
    pair: bool,
    /// The completion code is pasted into the terminal instead of coming back by redirect.
    paste: bool,
}

struct Fresh {
    server: StandIn,
    redirect: Arc<Mutex<Option<(u16, String)>>>,
    flow_id: String,
    open_token: String,
    completion_code: String,
}

impl Fresh {
    fn new(replay: &PairReplay, confirm: bool, later_steps: Vec<Step>) -> Self {
        Self::with_confirmed_account(replay, confirm, later_steps, ACCOUNT)
    }

    fn with_confirmed_account(
        replay: &PairReplay,
        confirm: bool,
        later_steps: Vec<Step>,
        account: &str,
    ) -> Self {
        Self::build(replay, vec![], confirm, later_steps, account)
    }

    /// A sign-in without --pair, whose completion code is pasted into the terminal.
    fn build_plain(replay: &PairReplay, earlier: Vec<Step>, later: Vec<Step>) -> Self {
        let asked = Asked {
            pair: false,
            paste: true,
        };
        Self::build_mode(replay, earlier, true, later, ACCOUNT, asked)
    }

    /// A sign-in that the run starts only after the `earlier_steps` were served.
    fn build(
        replay: &PairReplay,
        earlier_steps: Vec<Step>,
        confirm: bool,
        later_steps: Vec<Step>,
        account: &str,
    ) -> Self {
        let asked = Asked {
            pair: true,
            paste: false,
        };
        Self::build_mode(replay, earlier_steps, confirm, later_steps, account, asked)
    }

    fn build_mode(
        replay: &PairReplay,
        earlier_steps: Vec<Step>,
        confirm: bool,
        later_steps: Vec<Step>,
        account: &str,
        Asked { pair, paste }: Asked,
    ) -> Self {
        let flow_id = replay.replay.flow_id();
        let open_token = URL_SAFE_NO_PAD.encode([29; 32]);
        let code_bytes = [30; 32];
        let completion_code = URL_SAFE_NO_PAD.encode(code_bytes);
        let fingerprint = machine::fingerprint(s(
            &replay.replay.computer()["device"],
            "machine_ed25519_hex",
        ))
        .unwrap();
        let code_hash = machine::hash(&code_bytes);
        let github_login = (replay.method == "github").then_some(GITHUB_LOGIN);
        let email = (replay.method == "email").then_some("pair-vector@example.test");
        let challenge_payload = json!({
            "purpose": "machine_complete", "account": account, "flow_id": flow_id,
            "key_fingerprint": fingerprint, "completion_code_hash": code_hash,
            "signed_in_as": {"method": replay.method, "email": email, "github_login": github_login}
        });
        let challenge = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(challenge_payload.to_string()),
            URL_SAFE_NO_PAD.encode([31; 32])
        );
        let redirect = Arc::new(Mutex::new(None));
        let redirect_for_start = Arc::clone(&redirect);
        let mut start_body = json!({
            "method": replay.asked_method.unwrap_or(replay.method), "ed25519_pubkey_hex": replay.replay.computer()["device"]["machine_ed25519_hex"],
            "label": replay.replay.computer()["name"], "replaces": null, "platform": test_platform(),
            "pair": true, "handoff_mode": "loopback", "accepts_decline": true
        });
        if !pair {
            start_body.as_object_mut().unwrap().remove("pair");
        }
        if paste {
            start_body["handoff_mode"] = json!("paste");
            start_body
                .as_object_mut()
                .unwrap()
                .remove("accepts_decline");
        }
        let start_flow = flow_id.clone();
        let start_token = open_token.clone();
        let complete_body = json!({"flow_id": flow_id, "completion_code": completion_code});
        let challenge_body = complete_body.clone();
        let mut steps = earlier_steps;
        steps.extend([
            Step::new("POST", "/v1/machine/enroll/start", Value::Null)
                .expect(move |req| {
                    let mut received = req.body().clone();
                    if paste {
                        assert_eq!(received, start_body);
                        return;
                    }
                    let port = u16::try_from(
                        received
                            .as_object_mut()
                            .unwrap()
                            .remove("loopback_port")
                            .unwrap()
                            .as_u64()
                            .unwrap(),
                    )
                    .unwrap();
                    let secret = received
                        .as_object_mut()
                        .unwrap()
                        .remove("handoff_secret")
                        .unwrap();
                    *redirect_for_start.lock().unwrap() =
                        Some((port, secret.as_str().unwrap().into()));
                    assert_eq!(received, start_body);
                })
                .reply_with(move |req| {
                    let base = format!("http://{}", req.header("host").unwrap());
                    let mut reply = json!({"flow_id": start_flow, "open_token": start_token,
                        "approval_url": approval_url(&base, &start_flow, &start_token),
                        "comparison_phrase": PHRASE, "expires_at_ms": machine::now_ms() + 120_000
                    });
                    if paste {
                        reply["paste_user_code"] = json!("ABCD-EFGH");
                    }
                    reply
                }),
            Step::new(
                "POST",
                "/v1/machine/complete/challenge",
                json!({"challenge": challenge, "expires_at_ms": machine::now_ms() + 120_000}),
            )
            .expect(move |req| assert_eq!(req.body(), &challenge_body)),
        ]);
        if confirm {
            let transcript = format!("cortexkit-machine-complete|v1|account.cortexkit.io|{account}|{flow_id}|{fingerprint}|{code_hash}|{challenge}");
            let mut request = complete_body;
            request["challenge"] = json!(challenge);
            request["sig_hex"] = json!(hex(&replay.key().sign(transcript.as_bytes()).to_bytes()));
            let completed = replay.replay.completed();
            steps.push(
                Step::new(
                    "POST",
                    "/v1/machine/complete",
                    json!({
                        "enrollment_authorization": completed.authorization.as_str(),
                        "attestation": completed.attestation.as_str()
                    }),
                )
                .expect(move |req| assert_eq!(req.body(), &request)),
            );
        }
        steps.extend(later_steps);
        if replay.ends_before_a_result {
            let start = steps
                .iter()
                .position(|step| step.path == "/v1/machine/enroll/start")
                .unwrap();
            steps.truncate(start + 1);
        }
        Self {
            server: StandIn::new(steps),
            redirect,
            flow_id,
            open_token,
            completion_code,
        }
    }

    fn hand_back(&self, stream: &Stream) {
        stream.expect(json!({"event": "link", "url": approval_url(&self.server.base, &self.flow_id, &self.open_token),
            "comparison_phrase": PHRASE, "sensitive": true}));
        stream.expect(json!({"event": "waiting", "for": "sign_in"}));
        self.return_code();
    }

    fn return_code(&self) {
        let reply = self.bring(&format!("code={}", self.completion_code));
        self.assert_redirect(&reply, "/signed-in");
    }

    /// What the browser gets when the page sends it back with `result`.
    fn bring(&self, result: &str) -> String {
        let (port, secret) = self.redirect.lock().unwrap().take().unwrap();
        let callback = format!(
            "/machine-enroll/complete?flow={}&secret={secret}&{result}",
            self.flow_id
        );
        callback_get(port, &callback)
    }

    /// The browser ends on a page of the account service.
    fn assert_redirect(&self, reply: &str, page: &str) {
        assert!(reply.starts_with("HTTP/1.1 303"), "{reply}");
        let location = format!("\r\nLocation: {}{page}\r\n", self.server.base);
        assert!(reply.contains(&location), "{reply}");
    }

    fn run(
        self,
        replay: &PairReplay,
        after_material: Vec<Value>,
        account: Option<&str>,
        tail: Vec<Value>,
        exit: i32,
    ) {
        self.run_after(replay, vec![], after_material, account, tail, exit);
    }

    /// `run` with Connected Devices steps that come before it stages its keys.
    fn run_after(
        self,
        replay: &PairReplay,
        before_material: Vec<Value>,
        after_material: Vec<Value>,
        account: Option<&str>,
        tail: Vec<Value>,
        exit: i32,
    ) {
        let mut script = before_material;
        script.push(replay.material(&self.server.base));
        script.extend(after_material);
        let mut stream = replay.stream(replay.command(&self.server.base, script, account));
        self.hand_back(&stream);
        stream.finish(tail, exit);
        replay.finish_script();
        self.server.finish();
    }
}

fn callback_get(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    read_http(&mut stream)
}

#[test]
fn streams_full_pair_success() {
    check_full_pair_success("github", GITHUB_LOGIN);
}

#[test]
fn google_pair_login_without_verified_email_completes_and_saves_the_method() {
    // The Google recordings use plain paste enrollment, not loopback pairing.
    // Substitute Google for the identity and method in the recorded pair's flow.
    check_full_pair_success("google", ACCOUNT);
}

#[test]
fn email_pair_with_paste_starts_enrollment_and_prints_the_note_before_the_link() {
    let replay = PairReplay::with_method("email");
    let flow = replay.replay.flow_id();
    let token = URL_SAFE_NO_PAD.encode([29; 32]);
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/enroll/start",
        Value::Null,
    )
    .expect(|req| {
        assert_eq!(req.body()["method"], "email");
        assert_eq!(req.body()["pair"], true);
        assert_eq!(req.body()["handoff_mode"], "paste");
    })
    .reply_with(move |req| {
        let base = format!("http://{}", req.header("host").unwrap());
        json!({"flow_id": flow, "open_token": token,
                    "approval_url": approval_url(&base, &flow, &token),
                    "comparison_phrase": PHRASE, "paste_user_code": "ABCD-EFGH",
                    "expires_at_ms": machine::now_ms() + 120_000})
    })]);
    let script = vec![replay.material(&server.base), cancel()];
    let mut command = replay.pair_command(&server.base, script, Some(ACCOUNT));
    command.args(["--paste", "--no-browser"]);
    let output = output_of(&mut command);
    let shown = String::from_utf8(output.stdout).unwrap();
    let note = "Email works only for an account that you already have; to make one, choose Passkey: it needs no other account. One of your devices has to allow this computer. If nobody answers, it gets in after 48 hours, or up to 7 days.";
    assert_eq!(shown.lines().filter(|line| *line == note).count(), 1);
    let link = shown.find("Open this page in a browser: ");
    assert!(link.is_some() && shown.find(note) < link);
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("Sign-in stopped. No completion code was sent."));
    assert_eq!(output.status.code(), Some(1));
    replay.finish_script();
    server.finish();
}

#[test]
fn email_pair_json_records_approval_and_decline_after_waiting() {
    for (approved, sample, exit) in [
        (
            true,
            include_str!("../fixtures/login-email-json-v1/approved.jsonl"),
            0,
        ),
        (
            false,
            include_str!("../fixtures/login-email-json-v1/declined.jsonl"),
            3,
        ),
    ] {
        let replay = PairReplay::with_method("email");
        let mut steps = vec![
            replay.challenge_step(replay.challenge()),
            replay.pair_step(),
            replay.pending_poll(),
        ];
        if approved {
            steps.extend(replay.collect_steps());
        } else {
            let mut view = replay.registered()["enrollment"].clone();
            view["state"] = json!("cancelled");
            steps.push(replay.poll(view));
        }
        let fresh = Fresh::new(&replay, true, steps);
        let server = &fresh.server;
        let script = vec![
            replay.material(&server.base),
            no_copy(),
            replay.proofs(),
            replay.adopt(),
            replay.status("pending"),
            replay.status(if approved { "active" } else { "pending" }),
        ];
        let mut stream = Stream::start(&mut replay.command(&server.base, script, Some(ACCOUNT)));
        let sample = sample.replace("https://account.example.test", &server.base);
        let mut events = sample
            .lines()
            .map(|line| serde_json::from_str(line).unwrap());
        stream.expect(events.next().unwrap());
        stream.expect(events.next().unwrap());
        fresh.return_code();
        stream.finish(events.collect(), exit);
        let state = Machine::load(&replay.run.paths.machine).unwrap();
        assert_eq!(state.signin_method.as_deref(), Some("email"));
        assert_eq!(state.key_id.is_some(), approved);
        assert!(!replay.run.paths.enrollment.exists());
        replay.finish_script();
        fresh.server.finish();
    }
}

#[test]
fn email_pair_json_records_the_service_cooldown_on_a_new_attempt() {
    let replay = PairReplay::with_method("email");
    let steps = vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step().status(429).raw_reply(
            json!({"error": "enrollment_cooldown", "retry_after_s": 18_000}).to_string(),
        ),
    ];
    let fresh = Fresh::new(&replay, true, steps);
    let script = vec![
        replay.material(&fresh.server.base),
        no_copy(),
        replay.proofs(),
        cancel(),
    ];
    let mut stream = Stream::start(&mut replay.command(&fresh.server.base, script, Some(ACCOUNT)));
    let sample = include_str!("../fixtures/login-email-json-v1/cooldown.jsonl")
        .replace("https://account.example.test", &fresh.server.base);
    let mut events = sample
        .lines()
        .map(|line| serde_json::from_str(line).unwrap());
    stream.expect(events.next().unwrap());
    stream.expect(events.next().unwrap());
    fresh.return_code();
    stream.finish(events.collect(), 1);
    replay.finish_script();
    fresh.server.finish();
}

#[test]
fn email_login_recordings_pin_every_example_and_the_readme() {
    use sha2::{Digest, Sha256};

    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/login-email-json-v1");
    let checksums = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    let mut pinned = Vec::new();
    for line in checksums.lines() {
        let (expected, path) = line.split_once("  ").unwrap();
        assert_eq!(
            expected,
            hex(&Sha256::digest(fs::read(dir.join(path)).unwrap()))
        );
        pinned.push(path);
    }
    assert_eq!(
        pinned,
        [
            "README.md",
            "approved.jsonl",
            "cooldown.jsonl",
            "declined.jsonl",
            "methods.jsonl",
            "resume.jsonl"
        ]
    );
}

#[test]
fn email_pair_json_starts_waits_resumes_and_can_be_withdrawn() {
    let replay = PairReplay::with_method("email");
    let view = replay.registered()["enrollment"].clone();
    let wait = || {
        let enrollment = view.clone();
        replay
            .pending_poll()
            .reply_with(move |_| json!({"enrollment": enrollment, "retry_after_s": 60}))
    };
    let mut cancelled = view.clone();
    cancelled["state"] = json!("cancelled");
    let route = format!("/v1/machine/enrollments/{}", s(&view, "enrollment_id"));
    let recorded = replay
        .replay
        .case("after approval: machine collect challenge");
    let challenge = s(&recorded["reply"], "body").replace("collect", "withdraw");
    let fresh = Fresh::new(
        &replay,
        true,
        vec![
            replay.challenge_step(replay.challenge()),
            replay.pair_step(),
            wait(),
            replay.pending_poll(), // Read-only status between the two runs.
            wait(),
            Step::new("POST", format!("{route}/proof/challenge"), Value::Null)
                .raw_reply(challenge)
                .expect(|request| assert_eq!(request.body()["purpose"], "withdraw")),
            Step::new(
                "POST",
                format!("{route}/cancel"),
                json!({"enrollment": cancelled}),
            ),
        ],
    );
    let server = &fresh.server;
    let stop_waiting = |mut stream: Stream| {
        stream.child.kill().unwrap();
        stream.child.wait().unwrap();
        let mut stderr = Vec::new();
        stream
            .child
            .stderr
            .take()
            .unwrap()
            .read_to_end(&mut stderr)
            .unwrap();
        assert!(
            stderr.is_empty(),
            "waiting in JSON mode should not print a human note"
        );
    };
    let script = vec![
        replay.material(&server.base),
        no_copy(),
        replay.proofs(),
        replay.adopt(),
        replay.status("pending"),
    ];
    let stream = Stream::start(&mut replay.command(&server.base, script, Some(ACCOUNT)));
    fresh.hand_back(&stream);
    stream.expect(code_event());
    stream.expect(approval_wait());
    stop_waiting(stream);
    replay.finish_script();

    let state = Machine::load(&replay.run.paths.machine).unwrap();
    assert_eq!(state.signin_method.as_deref(), Some("email"));
    assert!(state.key_id.is_none());
    assert!(replay.run.paths.enrollment.exists());

    let status = output_of(replay.cli(&server.base).args(["status", "--json"]));
    assert_eq!(status.status.code(), Some(0));
    let status: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["signed_in"], false);
    assert_eq!(status["joining"]["state"], "waiting");

    // Resume using the saved method and never start another sign-in.
    let resuming = PairReplay {
        method: "github", // The command helper omits --method for the default.
        view_method: Some("email"),
        ..replay
    };
    let mut command = resuming.command(&server.base, vec![resuming.status("pending")], None);
    let stream = Stream::start(command.arg("--resume"));
    for line in include_str!("../fixtures/login-email-json-v1/resume.jsonl").lines() {
        stream.expect(serde_json::from_str(line).unwrap());
    }
    stop_waiting(stream);
    resuming.finish_script();

    let output = halves::withdraw(
        &resuming,
        server,
        vec![resuming.status("pending"), resuming.cancel_own()],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout)
        .contains("This computer's request was cancelled. It can ask again in 24 hours."));
    assert!(!resuming.run.paths.enrollment.exists());
    fresh.server.finish();
}

fn check_full_pair_success(method: &'static str, expected_account: &str) {
    let replay = PairReplay::with_method(method);
    let mut steps = vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step(),
        replay.pending_poll(),
    ];
    steps.extend(replay.collect_steps());
    Fresh::new(&replay, true, steps).run(
        &replay,
        vec![
            no_copy(),
            replay.proofs(),
            replay.adopt(),
            replay.status("pending"),
            replay.status("active"),
        ],
        Some(expected_account),
        vec![code_event(), approval_wait(), done()],
        0,
    );
    let saved = Machine::load(&replay.run.paths.machine).unwrap();
    assert_eq!(saved.account, ACCOUNT);
    assert_eq!(saved.signin_method.as_deref(), Some(method));
    assert!(saved.key_id.is_some());
    assert!(enrollment_state::load(&replay.run.paths.enrollment)
        .unwrap()
        .is_none());
}

#[test]
fn streams_resume_without_signing_in_again() {
    let replay = PairReplay::new();
    let mut steps = vec![replay.pending_poll()];
    steps.extend(replay.collect_steps());
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    Stream::start(&mut replay.command(
        &server.base,
        vec![
            replay.adopt(),
            replay.status("pending"),
            replay.status("active"),
        ],
        None,
    ))
    .finish(
        vec![
            json!({"event": "resumed"}),
            code_event(),
            approval_wait(),
            done(),
        ],
        0,
    );
    replay.finish_script();
    server.finish();
}

#[test]
fn a_new_sign_in_without_an_account_is_refused_before_any_link() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    Stream::start(&mut replay.command(&server.base, vec![], None)).finish(
        vec![refused(
            "needs_account",
            &machine::Error::NeedsAccount.to_string(),
        )],
        1,
    );
    replay.finish_script();
    assert!(server.requests().is_empty());
    assert!(!replay.run._dir.path().join("callosum-called").exists());
    assert!(!replay.run.paths.machine.exists());
    server.finish();
}

#[test]
fn completion_attestation_must_name_the_confirmed_account() {
    let replay = PairReplay::new();
    Fresh::with_confirmed_account(&replay, true, vec![], "01K00000000000000000000F99").run(
        &replay,
        vec![cancel()],
        Some(GITHUB_LOGIN),
        vec![refused(
            "invalid_identity",
            "The enrollment does not match the confirmed account or method; refusing to continue.",
        )],
        1,
    );
    assert!(!replay.run.paths.machine.exists());
    assert!(!replay.run.paths.enrollment.exists());
}

#[test]
fn explicit_account_must_match_saved_pair_and_active_machine() {
    for pair_pending in [true, false] {
        let replay = PairReplay::new();
        let server = StandIn::new(if pair_pending {
            // Only a deleted account would let the request make way for another one.
            vec![replay.pending_poll()]
        } else {
            vec![Step::new(
                "POST",
                "/v1/machine/token/challenge",
                json!({
                    "challenge": "not-for-the-requested-account", "expires_at_ms": machine::now_ms() + 60_000,
                }),
            )]
        });
        replay.store_pending(&server.base);
        if !pair_pending {
            let (mut machine, pending) = (
                Machine::load(&replay.run.paths.machine).unwrap(),
                enrollment_state::load(&replay.run.paths.enrollment)
                    .unwrap()
                    .unwrap(),
            );
            machine.key_id.clone_from(&pending.target_machine_key_id);
            machine.save(&replay.run.paths.machine).unwrap();
            enrollment_state::clear(&replay.run.paths.enrollment, &pending).unwrap();
        }
        Stream::start(&mut replay.command(&server.base, vec![], Some("01K00000000000000000000F99")))
            .finish(vec![caused(refused("account_mismatch", &format!("Account mismatch: expected 01K00000000000000000000F99, but the sign-in used {ACCOUNT}; refusing to sign.")), "account_mismatch", "sign_in", None)], 1);
        replay.finish_script();
        assert_eq!(
            enrollment_state::load(&replay.run.paths.enrollment)
                .unwrap()
                .is_some(),
            pair_pending
        );
        server.finish();
    }
}

#[test]
fn streams_pair_mismatch_before_requesting_proofs() {
    let replay = PairReplay::new();
    let mut challenge = replay.challenge();
    challenge["pair_approval_fingerprint"] = json!("ab".repeat(32));
    Fresh::new(&replay, true, vec![replay.challenge_step(challenge)]).run(&replay, vec![no_copy(), cancel()], Some(GITHUB_LOGIN),
        vec![refused("pair_mismatch", "The account service sent a pair reply that does not match this computer's request; nothing was saved for it.")], 1);
}

#[test]
fn streams_answered_registration_refusals() {
    for (http, wire_code, stream_code, message, exit, cause) in [
        (
            401,
            "auth_failed",
            "service_refused",
            "account service refused the request (401 Unauthorized). Authentication failed. [auth_failed]",
            1,
            None,
        ),
        (
            403,
            "account_deleted",
            "account_deleted",
            "This account no longer exists, so this computer didn't join it. To join another account, run `ck account login --pair`.",
            5,
            Some(("account_deleted", "sign_in")),
        ),
        (
            409,
            "account_deletion_pending",
            "account_deletion_pending",
            deletion::PENDING_MESSAGE,
            6,
            Some(("account_deletion_pending", "wait")),
        ),
    ] {
        let replay = PairReplay::new();
        let steps = vec![
            replay.challenge_step(replay.challenge()),
            replay.pair_step().refusal(http, wire_code),
        ];
        Fresh::new(&replay, true, steps).run(
            &replay,
            vec![no_copy(), replay.proofs(), cancel()],
            Some(GITHUB_LOGIN),
            vec![match cause {
                Some((code, group)) => caused(refused(stream_code, message), code, group, None),
                None => refused(stream_code, message),
            }],
            exit,
        );
        assert!(
            enrollment_state::load_registration(&replay.run.registration)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn streams_lost_registration_reply_and_keeps_it_for_retry() {
    let replay = PairReplay::new();
    let steps = vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step().disconnect(),
        replay.pair_step().disconnect(),
    ];
    Fresh::new(&replay, true, steps).run(&replay, vec![no_copy(), replay.proofs()], Some(GITHUB_LOGIN),
        vec![caused(refused("pair_reply_lost", "This computer's join request went out, but its reply was lost twice. Run `ck account login --pair` again within 24 hours: it finishes the request, or starts a new sign-in if the request never arrived."), "pair_reply_unconfirmed", "connection", "unknown")], 1);
    assert!(
        enrollment_state::load_registration(&replay.run.registration)
            .unwrap()
            .is_some()
    );
}

const UNTRUSTED_URL: &str = "https://rdv.cortexkit.io.invalid";
const UNTRUSTED_RDV_MESSAGE: &str =
    "Refusing to send pair credentials to an untrusted rendezvous URL; expected https://rdv.cortexkit.io.";

#[test]
fn refuses_untrusted_join_material_before_starting_sign_in() {
    let replay = PairReplay::new();
    let account = StandIn::new(vec![]);
    let mut command = replay.command(
        &account.base,
        vec![replay.material(UNTRUSTED_URL)],
        Some(GITHUB_LOGIN),
    );
    Stream::start(&mut command).finish(
        vec![refused("untrusted_rendezvous", UNTRUSTED_RDV_MESSAGE)],
        1,
    );
    replay.finish_script();
    account.finish();
}

#[test]
fn resume_refuses_untrusted_saved_origin_without_erasing_the_registration() {
    let replay = PairReplay::new();
    let account = StandIn::new(vec![]);
    let proxy = StandIn::new(vec![]);
    let path = &replay.run.registration;
    let request = body(replay.replay.case("pair challenge"), "request");
    for saved_at_ms in [machine::now_ms(), 0] {
        enrollment_state::save_registration(
            path,
            PairRegistration {
                write_id: String::new(),
                saved_at_ms,
                rendezvous_origin: UNTRUSTED_URL.into(),
                service_origin: account.base.clone(),
                account: ACCOUNT.into(),
                challenge_id: s(&replay.challenge(), "challenge_id").into(),
                machine_ed25519_pubkey_hex: s(&request, "machine_ed25519_pubkey_hex").into(),
                x25519_pubkey_hex: s(&request, "x25519_pubkey_hex").into(),
                ed25519_pubkey_hex: s(&request, "ed25519_pubkey_hex").into(),
                body: Zeroizing::new(body(replay.replay.case("pair"), "request").to_string()),
            },
        )
        .unwrap();
        let original = fs::read(path).unwrap();
        let mut command = replay.command(&account.base, vec![], Some(GITHUB_LOGIN));
        command
            .env("HTTPS_PROXY", &proxy.base)
            .env("https_proxy", &proxy.base)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
        Stream::start(&mut command).finish(
            vec![refused("untrusted_rendezvous", UNTRUSTED_RDV_MESSAGE)],
            1,
        );
        assert_eq!(fs::read(path).unwrap(), original);
        replay.finish_script();
    }
    account.finish();
    proxy.finish();
}

#[test]
fn streams_foreign_or_unidentified_active_status_as_refusal() {
    for status in [
        json!({"state": "active", "account": "01K00000000000000000000F99"}),
        json!({"state": "active"}),
    ] {
        let replay = PairReplay::new();
        // The account service still has the request, so it stays saved.
        let server = StandIn::new(vec![replay.pending_poll()]);
        replay.store_pending(&server.base);
        let script = vec![replay.adopt(), step("status", Value::Null, status)];
        Stream::start(&mut replay.command(&server.base, script, None)).finish(vec![
            json!({"event": "resumed"}),
            refused("join_unreadable", "Connected Devices could not take this computer's half of the join. The request stays pending here; run `ck account login --pair` to retry."),
        ], 1);
        replay.finish_script();
        assert!(replay.run.paths.enrollment.exists());
        server.finish();
    }
}

#[test]
fn status_must_name_the_pending_account_before_collect() {
    let replay = PairReplay::new();
    let mut view = replay.registered()["enrollment"].clone();
    view["account"] = json!("01K00000000000000000000F99");
    view["state"] = json!("active");
    let server = StandIn::new(vec![replay.poll(view)]);
    replay.store_pending(&server.base);
    Stream::start(&mut replay.command(
        &server.base,
        vec![replay.adopt(), replay.status("pending")],
        None,
    ))
    .finish(
        vec![
            json!({"event": "resumed"}),
            refused(
                "invalid_machine_response",
                "Invalid machine proof or server response.",
            ),
        ],
        1,
    );
    replay.finish_script();
    assert!(Machine::load(&replay.run.paths.machine)
        .unwrap()
        .key_id
        .is_none());
    assert!(enrollment_state::load(&replay.run.paths.enrollment)
        .unwrap()
        .is_some());
    server.finish();
}

/// Somebody who lost every other device comes back hours later, and asks this command.
#[test]
fn status_says_where_the_waiting_request_of_this_computer_stands() {
    let replay = PairReplay::new();
    let waiting = replay.registered()["enrollment"].clone();
    let with = |member: &str, value: &str| {
        let mut view = waiting.clone();
        view[member] = json!(value);
        view
    };
    let due = cortexkit_account_cli::notice::local_moment(
        s(&waiting, "activate_after_ms").parse().unwrap(),
    );
    let waits = "This computer waits for approval on another device of yours.";
    let finish = "`ck account login --pair`";
    for (view, expected) in [
        (
            Some(waiting.clone()),
            format!("{waits} It turns on by itself at {due} unless cancelled. Run {finish} to see its code."),
        ),
        (
            Some(with("automatic_hold", "security_email_unavailable")),
            format!("{waits} Waiting alone isn't enough,"),
        ),
        (
            Some(with("state", "active")),
            format!("This computer was added to your account. It finishes by itself in a few minutes, or at once with {finish}."),
        ),
        // Waiting doesn't free a place.
        (
            Some({
                let mut view = with("state", "active");
                view["projection_failure"] = json!("enroll_limit");
                view
            }),
            format!("This computer was approved, but could not be added, because your account is at its device limit. On another computer of yours, run `ck callosum devices list`, then `ck callosum devices remove <device>` for one that you no longer use. Then run here {finish}."),
        ),
        (
            Some({
                let mut view = with("state", "active");
                view["projection_failure"] = json!("backlog_capacity");
                view
            }),
            format!("because the account service has too much to do right now. To try again, run {finish}."),
        ),
        (
            Some(with("state", "cancelled")),
            "This computer's request has ended without a yes. It can ask again 24 hours after that.".into(),
        ),
        // The service doesn't answer as expected, so nothing is known about the request.
        (
            None,
            format!("This computer isn't on your account yet. Run {finish}"),
        ),
    ] {
        let id = s(&waiting, "enrollment_id");
        let path = format!("/v1/machine/enrollments/{id}");
        let step = match view {
            Some(view) => Step::new(
                "GET",
                path,
                json!({"enrollment": view, "retry_after_s": 60}),
            ),
            None => Step::new("GET", path, Value::Null).refusal(500, "internal_error"),
        };
        let server = StandIn::new(vec![step]);
        replay.store_pending(&server.base);
        fs::write(replay.script_path(), "[]").unwrap();
        let output = replay.cli(&server.base).arg("status").output().unwrap();
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(&expected), "{expected}\n{text}");
        assert_eq!(output.status.code(), Some(0), "{text}");
        // Asking changes nothing: the next login finishes or drops the request.
        assert!(enrollment_state::load(&replay.run.paths.enrollment)
            .unwrap()
            .is_some());
        server.finish();
    }
}

#[test]
fn saved_pair_identity_and_issuer_are_checked_before_adoption() {
    for wrong_issuer in [false, true] {
        let replay = PairReplay::new();
        let server = StandIn::new(vec![]);
        replay.store_pending(&server.base);
        let path = &replay.run.paths.enrollment;
        let mut pending = enrollment_state::load(path).unwrap().unwrap();
        let refusal = if wrong_issuer {
            pending.service_origin = Some("https://other.invalid".into());
            refused(
                "invalid_machine_response",
                "Invalid machine proof or server response.",
            )
        } else {
            pending.account = "01K00000000000000000000F99".into();
            refused("invalid_identity", "The enrollment does not match the confirmed account or method; refusing to continue.")
        };
        enrollment_state::save(path, &pending).unwrap();
        Stream::start(&mut replay.command(&server.base, vec![], None)).finish(vec![refusal], 1);
        replay.finish_script();
        server.finish();
    }
}

/// By a clock that is an hour ahead, the sign-in has ended, and so have the two challenges that
/// this computer signs to join and to get its key. Only the service decides that, so it joins.
#[test]
fn a_clock_that_is_an_hour_ahead_signs_in_and_collects() {
    let replay = PairReplay::new();
    let ends = |challenge: Value| -> u64 { s(&challenge, "expires_at_ms").parse().unwrap() };
    let collect = body(
        replay
            .replay
            .case("after approval: machine collect challenge"),
        "reply",
    );
    let an_hour_ahead = ends(replay.challenge()).max(ends(collect)) + 3_600_000;
    let mut steps = vec![
        replay.challenge_step(replay.challenge()),
        replay.pair_step(),
    ];
    steps.extend(replay.collect_steps());
    let fresh = Fresh::new(&replay, true, steps);
    let script = vec![
        replay.material(&fresh.server.base),
        no_copy(),
        replay.proofs(),
        replay.adopt(),
        replay.status("pending"),
        replay.status("active"),
    ];
    let mut command = replay.command(&fresh.server.base, script, Some(GITHUB_LOGIN));
    command.env("CK_ACCOUNT_TEST_NOW_MS", an_hour_ahead.to_string());
    let mut stream = Stream::start(&mut command);
    fresh.hand_back(&stream);
    stream.finish(vec![done()], 0);
    replay.finish_script();
    fresh.server.finish();
    let saved = Machine::load(&replay.run.paths.machine).unwrap();
    assert!(saved.key_id.is_some());
    assert!(!replay.run.paths.enrollment.exists());
}

#[test]
fn unconfirmed_registration_keeps_the_journal_and_never_adopts() {
    let wrong_state = {
        let replay = PairReplay::new();
        let mut reply = replay.registered();
        reply["status"] = json!("active");
        reply.to_string()
    };
    for reply in [wrong_state, "not JSON".into(), "x".repeat(1024 * 1024 + 1)] {
        let replay = PairReplay::new();
        let steps = vec![
            replay.challenge_step(replay.challenge()),
            replay.pair_step().raw_reply(reply),
        ];
        Fresh::new(&replay, true, steps).run(&replay, vec![no_copy(), replay.proofs()], Some(GITHUB_LOGIN),
            vec![caused(refused("pair_reply_unconfirmed", "This computer's join request may have been accepted, but its reply could not be confirmed. Run `ck account login --pair` again to finish it."), "pair_reply_unconfirmed", "connection", "unknown")], 1);
        assert!(
            enrollment_state::load_registration(&replay.run.registration)
                .unwrap()
                .is_some()
        );
        assert!(enrollment_state::load(&replay.run.paths.enrollment)
            .unwrap()
            .is_none());
    }
}

/// The saved request is still alive, so nobody is told to start over.
fn join_over(code: &str) -> String {
    format!("Connected Devices on this computer says that this join is over ({code}). Your account hasn't confirmed that, so the request stays saved here, and you don't need to start over. Run `ck account login --pair` again in a few minutes. If `ck account status` says then that this computer still waits for approval, you can withdraw the request with `ck account devices cancel`.")
}

fn join_ended() -> Value {
    join_error(
        "status",
        Value::Null,
        3,
        "join_cancelled",
        "the join was cancelled",
    )
}

fn active_key_id(replay: &PairReplay) -> String {
    s(&replay.active_view()["machine"], "key_id").to_owned()
}

/// What the end of a run asks Connected Devices when only the account key is there.
fn has_no_other_half(replay: &PairReplay) -> [Value; 3] {
    [
        join_ended(),
        replay.material("https://rdv.cortexkit.io"),
        cancel(),
    ]
}

/// The run ends with the advice for a computer that has only its account key, which is saved.
fn ends_with_only_the_account_key(replay: &PairReplay, server: &StandIn, script: Vec<Value>) {
    let mut command =
        account_key::without_a_usable_temp_folder(replay.command(&server.base, script, None));
    let missing = refused("connected_devices_refused", account_key::OTHER_HALF_MISSING);
    Stream::start(&mut command).finish(vec![json!({"event": "resumed"}), missing], 3);
    replay.finish_script();
    assert!(!replay.run.paths.enrollment.exists());
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert_eq!(machine.key_id, Some(active_key_id(replay)));
}

/// Connected Devices lost its half right after the account key arrived. The account still shows
/// the request as active, but nobody could finish or withdraw it, so the person learns how to
/// sign in Connected Devices, and that leads to a computer that is done.
#[test]
fn a_join_lost_after_the_account_key_leaves_a_computer_with_only_that_key() {
    let replay = PairReplay::new();
    let mut steps = Vec::from(replay.collect_steps());
    steps.extend(account_key::key_works(&active_key_id(&replay)));
    steps.extend(account_key::key_works(&active_key_id(&replay)));
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    let mut script = vec![replay.adopt(), replay.status("pending"), join_ended()];
    script.extend(has_no_other_half(&replay));
    ends_with_only_the_account_key(&replay, &server, script);

    let script = vec![replay.status("active")];
    Stream::start(&mut replay.command(&server.base, script, None)).finish(vec![done()], 0);
    replay.finish_script();
    server.finish();
}

/// The account approved the request, but Connected Devices has no such join any more. The
/// request can't be withdrawn then, so the account key is collected all the same.
#[test]
fn a_join_lost_after_the_approval_still_brings_the_account_key() {
    let none = || step("status", Value::Null, json!({"state": "none"}));
    for lost in [join_ended(), none()] {
        let replay = PairReplay::new();
        let mut steps = vec![replay.poll(replay.active_view())];
        steps.extend(replay.collect_steps());
        steps.extend(account_key::key_works(&active_key_id(&replay)));
        let server = StandIn::new(steps);
        replay.store_pending(&server.base);
        let mut script = vec![replay.adopt(), lost];
        script.extend(has_no_other_half(&replay));
        ends_with_only_the_account_key(&replay, &server, script);
        server.finish();
    }

    // The answer to the collection is lost, too. The next run finds the key that it asked for.
    let replay = PairReplay::new();
    let [poll, proof, collect] = replay.collect_steps();
    let mut steps = vec![
        replay.poll(replay.active_view()),
        poll,
        proof,
        collect.disconnect(),
    ];
    steps.extend(account_key::key_works(&active_key_id(&replay)));
    steps.extend(account_key::key_works(&active_key_id(&replay)));
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    let script = vec![replay.adopt(), join_ended()];
    let output = output_of(&mut replay.command(&server.base, script, None));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    replay.finish_script();
    let mut script = vec![join_ended()];
    script.extend(has_no_other_half(&replay));
    ends_with_only_the_account_key(&replay, &server, script);
    server.finish();
}

/// Connected Devices refuses for a reason that doesn't end this join, or answers about another
/// one. The account approved the request, so neither may close it without Connected Devices.
#[test]
fn only_a_known_end_of_this_very_join_ends_it() {
    let own = PairReplay::new().registered()["enrollment"]["enrollment_id"].clone();
    for (detail, code, exit) in [
        (json!({"reason": "blocked"}), "join_refused", 3),
        (
            json!({"reason": "blocked", "enrollment_id": own}),
            "join_refused",
            3,
        ),
        (
            json!({"reason": "ended", "enrollment_id": "01K00000000000000000000F98"}),
            "join_unreadable",
            1,
        ),
        (
            json!({"reason": "ended", "account_id": "01K00000000000000000000F99"}),
            "join_unreadable",
            1,
        ),
    ] {
        for has_key in [false, true] {
            let replay = PairReplay::new();
            let mut steps = vec![];
            if has_key {
                steps.extend(finish::key_works(&replay));
            }
            steps.push(replay.poll(replay.active_view()));
            let server = StandIn::new(steps);
            replay.store_pending(&server.base);
            let mut answer = join_error("status", Value::Null, 3, "fed_join_refused", "refused");
            answer["reply"]["error"]["detail"] = detail.clone();
            let mut script = vec![answer];
            if has_key {
                finish::collected(&replay);
            } else {
                script.insert(0, replay.adopt());
            }
            let output = output_of(&mut replay.command(&server.base, script, None));
            replay.finish_script();
            server.finish();
            let shown = String::from_utf8(output.stdout).unwrap();
            assert!(shown.contains(&format!("{code:?}")), "{shown}");
            assert_eq!(output.status.code(), Some(exit), "{shown}");
            let machine = Machine::load(&replay.run.paths.machine).unwrap();
            assert_eq!(machine.key_id, None);
            assert!(replay.run.paths.enrollment.exists());
        }
    }
}

/// An answer that can't be used says nothing about the join, so an approved request waits.
#[test]
fn an_unreadable_answer_after_the_approval_changes_nothing() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![replay.poll(replay.active_view())]);
    replay.store_pending(&server.base);
    let unnamed = step("status", Value::Null, json!({"state": "active"}));
    let script = vec![replay.adopt(), unnamed];
    let output = output_of(&mut replay.command(&server.base, script, None));
    let shown = String::from_utf8(output.stdout).unwrap();
    assert!(shown.contains("join_unreadable"), "{shown}");
    replay.finish_script();
    let pending = enrollment_state::load(&replay.run.paths.enrollment)
        .unwrap()
        .unwrap();
    assert!(!pending.pair.unwrap().collect_sent);
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert_eq!(machine.key_id, None);
    server.finish();
}

#[test]
fn device_reconciliation_leaves_pair_state_owned_by_login() {
    for (collected, lock_held) in [(false, false), (true, false), (true, true)] {
        let replay = PairReplay::new();
        // If a login is not holding the lock, these commands read the status to
        // explain their refusal but leave the stored pair for login to finish.
        let server = StandIn::new(if lock_held {
            vec![]
        } else {
            vec![replay.pending_poll(), replay.pending_poll()]
        });
        replay.store_pending(&server.base);
        let path = &replay.run.paths.enrollment;
        let mut pending = enrollment_state::load(path).unwrap().unwrap();
        if collected {
            let pair = pending.pair.as_mut().unwrap();
            pair.handoff = None;
            if lock_held {
                // New-format collect is already durable; owner is about to check
                // Connected Devices and has not published the machine as active.
                pair.collected_key_id
                    .clone_from(&pending.target_machine_key_id);
            } else {
                // Older clients saved the machine before the pair could finish.
                pair.vault_collected = true;
                pending.target_machine_key_id = Some(pending.device_id.clone());
                let mut machine = Machine::load(&replay.run.paths.machine).unwrap();
                machine.key_id.clone_from(&pending.target_machine_key_id);
                machine.save(&replay.run.paths.machine).unwrap();
            }
            enrollment_state::save(path, &pending).unwrap();
        }
        let _owner = lock_held.then(|| enrollment_state::TransitionLock::acquire(path).unwrap());
        let saved = fs::read(path).unwrap();
        let id = pending.device_id.as_str();
        for args in [vec!["devices", "list"], vec!["link", "cancel", id]] {
            let out = replay.cli(&server.base).args(&args).output().unwrap();
            let text = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{args:?}");
            let next = if lock_held {
                "press Ctrl-C in its terminal, or cancel it in the app that started it"
            } else {
                "ck account login --pair"
            };
            assert!(text.contains(next), "{args:?}: {text}");
            assert_eq!(fs::read(path).unwrap(), saved, "{args:?}");
        }
        server.finish();
    }
}

#[test]
fn resumes_pair_after_committed_collect_lost_its_reply() {
    let replay = PairReplay::new();
    let [poll, proof, collect] = replay.collect_steps();
    let mut steps = vec![poll, proof, collect.disconnect()];
    steps.extend(replay.collect_steps());
    let server = StandIn::new(steps);
    replay.store_pending(&server.base);
    let mut first = Stream::start(&mut replay.command(
        &server.base,
        vec![replay.adopt(), replay.status("pending")],
        None,
    ));
    first.expect(json!({"event": "resumed"}));
    let line = first.lines.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&line).unwrap()["code"],
        "transport_error"
    );
    first.finish(vec![], 1);
    replay.finish_script();
    let pending = enrollment_state::load(&replay.run.paths.enrollment)
        .unwrap()
        .unwrap();
    assert!(pending.pair.unwrap().collected_key_id.is_none());
    Stream::start(&mut replay.command(&server.base, vec![replay.status("active")], None))
        .finish(vec![json!({"event": "resumed"}), done()], 0);
    replay.finish_script();
    assert_eq!(
        Machine::load(&replay.run.paths.machine).unwrap().key_id,
        pending.target_machine_key_id
    );
    assert!(enrollment_state::load(&replay.run.paths.enrollment)
        .unwrap()
        .is_none());
    server.finish();
}

#[test]
fn new_pair_does_not_repeat_a_refusal_vault_error_deletion_or_odd_end() {
    for (exit, reason, code, message, final_exit) in [
        (
            3,
            "fed_target_unavailable",
            "connected_devices_refused",
            "Connected Devices refused this step (fed_target_unavailable): This version of ck account doesn't know the reason.",
            3,
        ),
        (
            4,
            "no_machine_key",
            "connected_devices_unavailable",
            "Connected Devices is not available right now (no_machine_key): The vault has no account key for this computer.",
            4,
        ),
        (
            4,
            "account_deleted",
            "connected_devices_unavailable",
            "Connected Devices is not available right now (account_deleted): It may still be starting. Try again in a minute.",
            4,
        ),
        (
            7,
            "fed_target_unavailable",
            "connected_devices_unavailable",
            "Connected Devices is not available right now (not_started): ck callosum ended unexpectedly",
            4,
        ),
    ] {
        let replay = PairReplay::new();
        let server = StandIn::new(vec![]);
        let waits = replay.run._dir.path().join("waits");
        let script = vec![material_error(&replay, exit, reason)];
        let line = refused(code, message);
        let expected = if final_exit == 4 {
            caused(line, "connected_devices_unavailable", "wait", None)
        } else {
            line
        };
        let mut command = replay.command(&server.base, script, Some(ACCOUNT));
        command.env("CK_ACCOUNT_TEST_WAIT_LOG", &waits);
        Stream::start(&mut command).finish(vec![expected], final_exit);
        replay.finish_script();
        server.finish();
        assert!(!waits.exists());
        assert_no_pair_files(&replay);
    }
}

#[test]
fn new_pair_does_not_repeat_a_missing_helper() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    let waits = replay.run._dir.path().join("waits");
    let mut command = replay.command(&server.base, vec![], Some(ACCOUNT));
    command
        .env("CK_BIN", replay.run._dir.path().join("absent-ck"))
        .env("CK_ACCOUNT_TEST_WAIT_LOG", &waits);
    Stream::start(&mut command).finish(
        vec![caused(
            refused(
                "connected_devices_unavailable",
                "Connected Devices is not available right now (not_started): The Connected Devices helper could not complete its request.",
            ),
            "connected_devices_unavailable",
            "wait",
            None,
        )],
        4,
    );
    server.finish();
    assert!(!waits.exists());
    assert_no_pair_files(&replay);
}

#[test]
fn only_the_connected_devices_refusal_reports_an_account_signing_key_mismatch() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    let mut helper = join_error(
        "material",
        json!({"machine_key_id": MACHINE_KEY_ID}),
        3,
        "fed_join_refused",
        "untrusted diagnostic",
    );
    helper["reply"]["error"]["detail"] =
        json!({"reason": "account_key_mismatch", "account_id": ACCOUNT});
    Stream::start(&mut replay.command(&server.base, vec![helper], Some(ACCOUNT))).finish(
        vec![caused(
            refused(
                "connected_devices_refused",
                "Connected Devices refused this step (account_key_mismatch): This computer doesn't recognize the account's signing key. This never happens by itself. Don't sign in on this computer, and ask for help at cortexkit.io/support.",
            ),
            "account_key_mismatch",
            "sign_in",
            None,
        )],
        3,
    );
    replay.finish_script();
    server.finish();

    let replay = PairReplay::new();
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/enroll/start",
        Value::Null,
    )
    .refusal(409, "account_key_mismatch")]);
    let script = vec![replay.material(&server.base), cancel()];
    Stream::start(&mut replay.command(&server.base, script, Some(ACCOUNT))).finish(
        vec![refused("service_refused", "account service refused the request (409 Conflict). This version of ck account doesn't know the reason. [account_key_mismatch]")],
        1,
    );
    replay.finish_script();
    server.finish();
}

#[test]
fn streams_cancelled_approval_with_setup_exit_code() {
    let replay = PairReplay::new();
    let mut view = replay.registered()["enrollment"].clone();
    view["state"] = json!("cancelled");
    let server = StandIn::new(vec![replay.poll(view)]);
    replay.store_pending(&server.base);
    let script = vec![replay.adopt(), replay.status("pending")];
    Stream::start(&mut replay.command(&server.base, script, None)).finish(vec![
        json!({"event": "resumed"}),
        caused(refused("enrollment_cancelled", "This computer's request has ended without a yes. It can ask again 24 hours after that."), "enrollment_cancelled_wait", "wait", "yes"),
    ], 3);
    replay.finish_script();
    server.finish();
}

/// Connected Devices can hear of a cancellation first, and then says on every run that its
/// join is over. The account service decides what becomes of the saved request.
#[test]
fn a_join_that_connected_devices_ended_is_dropped_only_on_the_accounts_word() {
    let id = {
        let replay = PairReplay::new();
        s(&replay.registered()["enrollment"], "enrollment_id").to_owned()
    };
    let ended = json!({"error": {"code": "fed_join_refused", "message": "the join ended: cancelled",
        "detail": {"enrollment_id": id, "reason": "ended"}}});
    let answers = [
        json!({"step": "status", "input": null, "reply": ended, "exit": 3}),
        join_error("status", Value::Null, 3, "join_cancelled", "cancelled"),
        step("status", Value::Null, json!({"state": "none"})),
        step(
            "status",
            Value::Null,
            json!({"state": "cancelled", "enrollment_id": id}),
        ),
        step(
            "status",
            Value::Null,
            json!({"state": "ended", "reason": "cancelled"}),
        ),
    ];
    for answer in answers {
        for found in [true, false] {
            let replay = PairReplay::new();
            let mut view = replay.registered()["enrollment"].clone();
            view["state"] = json!("cancelled");
            let poll = if found {
                replay.poll(view)
            } else {
                replay.pending_poll().refusal(404, "enrollment_not_found")
            };
            let start = Step::new("POST", "/v1/machine/enroll/start", Value::Null)
                .refusal(503, "authentication_unavailable");
            let server = StandIn::new(vec![poll, start]);
            replay.store_pending(&server.base);
            let script = vec![replay.adopt(), answer.clone()];
            let ended = if found {
                machine::Error::EnrollmentCancelled
            } else {
                machine::Error::EnrollmentMissing
            };
            Stream::start(&mut replay.command(&server.base, script, None)).finish(
                vec![
                    json!({"event": "resumed"}),
                    caused(
                        refused("enrollment_cancelled", &ended.to_string()),
                        if found {
                            "enrollment_cancelled_wait"
                        } else {
                            "enrollment_missing"
                        },
                        if found { "wait" } else { "not_found" },
                        if found { Some("yes") } else { None },
                    ),
                ],
                3,
            );
            replay.finish_script();
            assert!(!replay.run.paths.enrollment.exists());

            // The next run is free to sign in again.
            let script = vec![replay.material(&server.base), cancel()];
            let mut again = replay.command(&server.base, script, Some(ACCOUNT));
            let output = again.output().unwrap();
            assert!(!String::from_utf8_lossy(&output.stdout).contains("resumed"));
            replay.finish_script();
            server.finish();
        }
    }
}

#[test]
fn a_join_that_connected_devices_ended_stays_saved_without_the_accounts_word() {
    let ended = refused("join_ended", &join_over("ended"));
    for answer in ["pending", "lost", "busy"] {
        let replay = PairReplay::new();
        let poll = match answer {
            "lost" => replay.pending_poll().disconnect(),
            "busy" => replay.pending_poll().refusal(503, "approval_unavailable"),
            _ => replay.pending_poll(),
        };
        let server = StandIn::new(vec![poll]);
        replay.store_pending(&server.base);
        let script = vec![
            replay.adopt(),
            join_error("status", Value::Null, 3, "ended", "the join ended"),
        ];
        Stream::start(&mut replay.command(&server.base, script, None))
            .finish(vec![json!({"event": "resumed"}), ended.clone()], 3);
        replay.finish_script();
        assert!(replay.run.paths.enrollment.exists());
        server.finish();
    }
}

/// The login holds this computer's lock while the vault works, so a vault that never answers
/// must not keep it.
#[test]
fn a_vault_that_does_not_answer_ends_the_login() {
    for verb in ["mint-signing-key", "grant"] {
        let mut replay = PairReplay::new();
        let root = replay.run._dir.path();
        replay.ck = platform::native_vault(
            root,
            json!({"mode": "pair-login", "no_reply": verb,
                "seed": replay.replay.computer()["machine_ed25519_seed_hex"]}),
        );
        if verb == "mint-signing-key" {
            fs::write(root.join("key-present"), "[]").unwrap();
        }
        let server = StandIn::new(vec![]);
        let mut command = replay.command(&server.base, vec![], Some(ACCOUNT));
        command.env("CK_ACCOUNT_TEST_VAULT_TIMEOUT_MS", "10000");
        Stream::start(&mut command).finish(
            vec![refused("vault_error", &machine::Error::Vault.to_string())],
            1,
        );
        let mark = replay.run._dir.path().join("waited-without-a-limit");
        assert!(!mark.exists(), "{verb} outlived its limit");
        assert!(!replay.run._dir.path().join("callosum-called").exists());
        assert!(server.requests().is_empty());
        // The login has given the lock back.
        drop(enrollment_state::TransitionLock::acquire(&replay.run.paths.enrollment).unwrap());
        server.finish();
    }
}

#[test]
fn streams_paste_refusal_without_reading_stdin() {
    let replay = PairReplay::new();
    let server = StandIn::new(vec![]);
    Stream::start(replay.command(&server.base, vec![], None).arg("--paste")).finish(
        vec![refused(
            "paste_requires_input",
            "JSON pair login cannot read a pasted completion code; run without --paste.",
        )],
        1,
    );
    replay.finish_script();
    server.finish();
}

#[test]
fn json_without_pair_is_a_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["login", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--pair"));
}
