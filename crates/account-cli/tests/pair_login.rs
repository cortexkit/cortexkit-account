//! The computer-pair login replayed against the server's recorded routes
//! (`fixtures/device-approval-pair/pair-flow.json`, from the real rendezvous and
//! account handlers). Every request this computer sends is compared with the recorded
//! request, so the vault key's pair proof and its collect proof must equal the server's
//! bytes, and every reply it reads is the recorded reply.

#![cfg(feature = "test-seam")]

#[path = "support/causes.rs"]
mod causes;
#[path = "pair_login/json.rs"]
mod json_cli;
mod support;

use std::{
    cell::Cell,
    net::TcpListener,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

use cortexkit_account_cli::{
    client::AccountClient,
    connected_devices::{
        Adopted, DeviceCopy, JoinStatus, JoinSteps, Material, ProofRequest, Proofs, StepError,
    },
    deletion::TerminalRefusal,
    devices::{pending_text, DevicesError, Terminal},
    enrollment_state,
    machine::{self, hex, Completed, Error, Machine, Paths},
    machine_signer::{MachineSigner, Signature},
    pair_login::{self, Resent, SignedIn, Staged},
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use support::{read_http, reply};
use zeroize::Zeroizing;

fn flow() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/device-approval-pair/pair-flow.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn case<'a>(flow: &'a Value, name: &str) -> &'a Value {
    flow["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("recorded case {name}"))
}

fn body(case: &Value, side: &str) -> Value {
    serde_json::from_str(case[side]["body"].as_str().unwrap()).unwrap()
}

fn seed(hex_seed: &str) -> SigningKey {
    SigningKey::from_bytes(&machine::unhex(hex_seed, 32).unwrap().try_into().unwrap())
}

/// The recorded computer's vault key, so this computer's signatures can be compared
/// with the recorded ones byte for byte.
struct VectorSigner(SigningKey);

impl MachineSigner for VectorSigner {
    fn public_key(&self) -> Result<String, Error> {
        Ok(hex(self.0.verifying_key().as_bytes()))
    }
    fn sign(&self, payload: &[u8]) -> Result<Signature, Error> {
        Ok(Signature {
            key_id: "0000000000000000".into(),
            public_key_hex: self.public_key()?,
            signature_hex: hex(&self.0.sign(payload).to_bytes()),
        })
    }
}

/// Connected Devices answering with the recorded computer's material and proofs,
/// keeping every hand-over it is given, and reporting its half's state from a script
/// (the last entry repeats).
struct RecordedJoin {
    proofs: Proofs,
    adopted: Mutex<Vec<Value>>,
    unavailable_first: Cell<bool>,
    states: Mutex<Vec<&'static str>>,
    status_calls: Cell<usize>,
    /// The states before the hand-over. Without one, nobody may ask then.
    before_hand_over: Cell<Option<&'static str>>,
    cancels: Cell<usize>,
    /// How often it was asked which copy of the computer it runs in.
    copies: Cell<usize>,
}

const MACHINE_KEY_ID: &str = "signing:ck-account-machine:1";

impl JoinSteps for RecordedJoin {
    fn material(&self, _: &str) -> Result<Material, StepError> {
        unreachable!("the test stages material itself")
    }
    fn device_copy(&self) -> Result<Option<DeviceCopy>, StepError> {
        self.copies.set(self.copies.get() + 1);
        Ok(None)
    }
    fn proofs(&self, request: &ProofRequest) -> Result<Proofs, StepError> {
        assert_eq!(request.machine_key_id, MACHINE_KEY_ID);
        Ok(self.proofs.clone())
    }
    fn cancel(&self) -> Result<(), StepError> {
        self.cancels.set(self.cancels.get() + 1);
        Ok(())
    }
    fn adopt(&self, handoff: &Zeroizing<Vec<u8>>) -> Result<Adopted, StepError> {
        if self.unavailable_first.replace(false) {
            return Err(StepError::Unavailable {
                code: "not_running".into(),
                message: "Connected Devices is not running".into(),
                helper_replied: true,
            });
        }
        let handoff: Value = serde_json::from_slice(handoff).unwrap();
        let enrollment_id = handoff["enrollment"]["enrollment_id"]
            .as_str()
            .unwrap()
            .to_owned();
        self.adopted.lock().unwrap().push(handoff);
        Ok(Adopted {
            enrollment_id,
            already_saved: false,
        })
    }
    fn status(&self) -> Result<JoinStatus, StepError> {
        if self.adopted.lock().unwrap().is_empty() {
            let state = self.before_hand_over.get();
            return Ok(JoinStatus {
                state: state
                    .expect("status is asked only after the hand-over")
                    .into(),
                enrollment_id: None,
                account: None,
            });
        }
        self.status_calls.set(self.status_calls.get() + 1);
        let mut states = self.states.lock().unwrap();
        let state = if states.len() > 1 {
            states.remove(0)
        } else {
            states[0]
        };
        if state == "ended" {
            return Err(StepError::Refused {
                code: "join_cancelled".into(),
                message: "the join was cancelled".into(),
                detail: None,
            });
        }
        if state == "account-held" {
            return Err(StepError::Terminal(TerminalRefusal::Pending));
        }
        // An active join names its enrollment and account, as Connected Devices does;
        // the test can also script a status for another account.
        let adopted = self.adopted.lock().unwrap();
        let view = &adopted.last().unwrap()["enrollment"];
        if state == "active-unnamed" {
            return Ok(JoinStatus {
                state: "active".into(),
                enrollment_id: None,
                account: None,
            });
        }
        let (state, account) = match state {
            "active-elsewhere" => ("active", Some("01K00000000000000000000F99".to_owned())),
            "active" => ("active", view["account"].as_str().map(str::to_owned)),
            other => (other, None),
        };
        Ok(JoinStatus {
            state: state.into(),
            enrollment_id: (state == "active")
                .then(|| view["enrollment_id"].as_str().map(str::to_owned))
                .flatten(),
            account,
        })
    }
}

/// No wait here takes any time. A run that would wait without an end, for example because a
/// recording is over, has to fail instead of hanging the check.
fn count_wait(waits: &AtomicUsize) {
    let before = waits.fetch_add(1, Ordering::SeqCst);
    assert!(before < 50, "the run waits without an end");
}

/// Uses the real clock, because the stored enrollment token's expiry is stamped from it.
struct Patient(Mutex<Vec<u64>>, AtomicUsize);

impl Patient {
    fn new() -> Self {
        Self(Mutex::new(Vec::new()), AtomicUsize::new(0))
    }
}

impl Terminal for Patient {
    fn prompt(&self, _: &str) -> Result<String, DevicesError> {
        Err(DevicesError::NeedsTerminal)
    }
    fn now_ms(&self) -> u64 {
        machine::now_ms()
    }
    async fn wait(&self, seconds: u64) {
        count_wait(&self.1);
        self.0.lock().unwrap().push(seconds);
    }
    fn interactive(&self) -> bool {
        false
    }
}

/// Keeps what a person reads about a waiting request.
#[derive(Default)]
struct Reader(Mutex<Vec<String>>, AtomicUsize);

impl Terminal for Reader {
    fn prompt(&self, _: &str) -> Result<String, DevicesError> {
        Err(DevicesError::NeedsTerminal)
    }
    fn now_ms(&self) -> u64 {
        machine::now_ms()
    }
    async fn wait(&self, _: u64) {
        count_wait(&self.1);
    }
    fn enrollment_progress(
        &self,
        progress: machine::EnrollmentProgress<'_>,
    ) -> Result<(), machine::Error> {
        if let machine::EnrollmentProgress::Pending(view) = progress {
            self.0
                .lock()
                .unwrap()
                .push(pending_text(view, self.now_ms()));
        }
        Ok(())
    }
}

/// A stand-in serving recorded replies in order and checking each request against its
/// recording: method and path, the bearer when one was recorded, and the JSON body or at
/// least the account key that it asks about.
struct Recorded {
    base: String,
    stopped: Arc<AtomicBool>,
    task: thread::JoinHandle<()>,
}

impl Recorded {
    fn new(steps: Vec<(Value, Option<(u16, String)>)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let stopped = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stopped);
        let task = thread::spawn(move || {
            for (step, replacement) in steps {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                !stopping.load(Ordering::SeqCst),
                                "nobody asked for {}",
                                step["name"]
                            );
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(error) => panic!("{error}"),
                    }
                };
                let request = read_http(&mut stream);
                let request_line = request.lines().next().unwrap();
                assert_eq!(
                    request_line,
                    format!(
                        "{} {} HTTP/1.1",
                        step["request"]["method"].as_str().unwrap(),
                        step["request"]["path"].as_str().unwrap()
                    ),
                    "{}",
                    step["name"]
                );
                if let Some(bearer) = step["request"]["authorization"].as_str() {
                    assert!(
                        request
                            .lines()
                            .filter_map(|line| line.split_once(':'))
                            .any(|(key, value)| key.eq_ignore_ascii_case("authorization")
                                && value.trim() == bearer),
                        "{}: bearer",
                        step["name"]
                    );
                }
                if let Some(expected) = step["request"]["body"].as_str() {
                    let actual = request.split_once("\r\n\r\n").unwrap().1;
                    if step["exact_body"] == true {
                        assert_eq!(actual.as_bytes(), expected.as_bytes(), "{}", step["name"]);
                    } else {
                        assert_eq!(
                            serde_json::from_str::<Value>(actual).unwrap(),
                            serde_json::from_str::<Value>(expected).unwrap(),
                            "{}",
                            step["name"]
                        );
                    }
                }
                if let Some(key_id) = step["request"]["key_id"].as_str() {
                    let actual = request.split_once("\r\n\r\n").unwrap().1;
                    let actual: Value = serde_json::from_str(actual).unwrap();
                    assert_eq!(actual["key_id"], key_id, "{}", step["name"]);
                }
                let (status, text) = replacement.unwrap_or_else(|| {
                    (
                        step["reply"]["status"].as_u64().unwrap() as u16,
                        step["reply"]["body"].as_str().unwrap().to_owned(),
                    )
                });
                // Status 0 stands for a reply lost on the way: the connection closes
                // after the request is read.
                if status != 0 {
                    reply(&mut stream, status, &text);
                }
            }
        });
        Self {
            base,
            stopped,
            task,
        }
    }

    /// Fails for a step that nobody asked for.
    fn finish(self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.task.join().unwrap();
    }
}

/// A status read on the account service, answered with a view the server recorded.
fn status_step(enrollment_id: &str, token: &str, view: &Value) -> (Value, Option<(u16, String)>) {
    (
        json!({
            "name": "vault status poll",
            "request": {
                "method": "GET",
                "path": format!("/v1/machine/enrollments/{enrollment_id}"),
                "authorization": format!("Bearer {token}"),
                "body": null
            }
        }),
        Some((
            200,
            json!({"enrollment": view, "retry_after_s": 60}).to_string(),
        )),
    )
}

/// A step of the exchange that shows whether the account key `key_id` works.
fn exchange_step(path: &str, key_id: &Value, reply: Value) -> (Value, Option<(u16, String)>) {
    (
        json!({
            "name": path,
            "request": {"method": "POST", "path": path, "authorization": null, "body": null,
                "key_id": key_id}
        }),
        Some((200, reply.to_string())),
    )
}

fn token_challenge_step(view: &Value) -> (Value, Option<(u16, String)>) {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let challenge = json!({"purpose": "worker_token", "account": view["account"],
        "key_id": view["machine"]["key_id"], "aud": machine::ACCOUNT_AUD});
    let sealed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(challenge.to_string()),
        URL_SAFE_NO_PAD.encode([2; 32])
    );
    exchange_step(
        "/v1/machine/token/challenge",
        &view["machine"]["key_id"],
        json!({"challenge": sealed, "expires_at_ms": machine::now_ms() + 60_000}),
    )
}

struct Run {
    _dir: tempfile::TempDir,
    paths: Paths,
    registration: PathBuf,
}

fn run_dir() -> Run {
    let dir = support::platform::tempdir();
    let base = dir.path().join("cortexkit/account");
    Run {
        paths: Paths {
            machine: base.join("machine.json"),
            enrollment: base.join("enrollment.json"),
        },
        registration: base.join("pair-registration.json"),
        _dir: dir,
    }
}

struct Replay {
    flow: Value,
    mode: &'static str,
}

impl Replay {
    fn computer(&self) -> &Value {
        &self.flow["computers"][self.mode]
    }

    fn case(&self, step: &str) -> &Value {
        case(&self.flow, &format!("{}: {step}", self.mode))
    }

    fn staged(&self) -> Staged {
        let challenge = body(self.case("pair challenge"), "request");
        Staged {
            material: Material {
                x25519_pubkey_hex: challenge["x25519_pubkey_hex"].as_str().unwrap().into(),
                ed25519_pubkey_hex: challenge["ed25519_pubkey_hex"].as_str().unwrap().into(),
                platform: challenge["platform"].as_str().unwrap().into(),
                push_seal_pubkey_hex: None,
                capabilities: Some(vec!["device-approval-v1".into()]),
                rendezvous_url: "http://127.0.0.1:9".into(),
            },
            machine_key_id: MACHINE_KEY_ID.into(),
        }
    }

    fn join(&self, unavailable_first: bool, states: Vec<&'static str>) -> RecordedJoin {
        let registration = body(self.case("pair"), "request");
        RecordedJoin {
            proofs: Proofs {
                device_ed25519_sig_hex: registration["device_ed25519_sig_hex"]
                    .as_str()
                    .unwrap()
                    .into(),
                device_x25519_proof_hex: registration["device_x25519_proof_hex"]
                    .as_str()
                    .unwrap()
                    .into(),
            },
            adopted: Mutex::new(Vec::new()),
            unavailable_first: Cell::new(unavailable_first),
            states: Mutex::new(states),
            status_calls: Cell::new(0),
            before_hand_over: Cell::new(None),
            cancels: Cell::new(0),
            copies: Cell::new(0),
        }
    }

    fn completed(&self) -> Completed {
        let challenge = body(self.case("pair challenge"), "request");
        Completed {
            authorization: Zeroizing::new(
                challenge["enrollment_authorization"]
                    .as_str()
                    .unwrap()
                    .into(),
            ),
            attestation: Zeroizing::new(challenge["attestation"].as_str().unwrap().into()),
        }
    }

    fn flow_id(&self) -> String {
        body(self.case("pair challenge"), "reply")["flow_id"]
            .as_str()
            .unwrap()
            .into()
    }

    fn registered(&self) -> Value {
        body(self.case("pair"), "reply")
    }
}

async fn register(
    replay: &Replay,
    server: &str,
    join: &RecordedJoin,
    run: &Run,
) -> Result<enrollment_state::Pending, pair_login::PairError> {
    let client = AccountClient::new(server).unwrap();
    let signer = VectorSigner(seed(
        replay.computer()["machine_ed25519_seed_hex"]
            .as_str()
            .unwrap(),
    ));
    let public = signer.public_key().unwrap();
    let flow_id = replay.flow_id();
    pair_login::register(
        &client,
        &pair_login::Rendezvous::new(server).unwrap(),
        join,
        &signer,
        &public,
        replay.computer()["name"].as_str().unwrap(),
        &replay.staged(),
        SignedIn {
            flow_id: &flow_id,
            completed: machine::ConfirmedEnrollment::from_recording(&json!({
                "account": replay.registered()["enrollment"]["account"],
                "signed_in_as": {"method": "github", "email": null, "github_login": "pair-vector"}
            }), replay.completed()).unwrap(),
        },
        &run.paths,
        &run.registration,
    )
    .await
}

#[tokio::test]
async fn an_enforced_account_registers_waits_hands_over_and_collects() {
    let replay = Replay {
        flow: flow(),
        mode: "enforced",
    };
    let registered = replay.registered();
    let enrollment_id = registered["enrollment"]["enrollment_id"].as_str().unwrap();
    let machine_token = registered["machine_enrollment_token"].as_str().unwrap();
    let active_view =
        body(replay.case("status after both halves collected"), "reply")["enrollment"].clone();
    let server = Recorded::new(vec![
        (replay.case("pair challenge").clone(), None),
        (replay.case("pair").clone(), None),
        status_step(enrollment_id, machine_token, &registered["enrollment"]),
        status_step(enrollment_id, machine_token, &active_view),
        (
            replay
                .case("after approval: machine collect challenge")
                .clone(),
            None,
        ),
        (replay.case("after approval: machine collect").clone(), None),
    ]);
    let run = run_dir();
    let join = replay.join(true, vec!["pending", "active"]);
    let pending = register(&replay, &server.base, &join, &run).await.unwrap();
    assert_eq!(pending.device_id, enrollment_id);
    assert!(pending.pair.as_ref().unwrap().handoff.is_some());
    assert!(
        enrollment_state::load_registration(&run.registration)
            .unwrap()
            .is_none(),
        "the saved body goes once its reply is stored"
    );

    let client = AccountClient::new(&server.base).unwrap();
    let signer = VectorSigner(seed(
        replay.computer()["machine_ed25519_seed_hex"]
            .as_str()
            .unwrap(),
    ));
    let terminal = Patient::new();
    Machine::load(&run.paths.machine)
        .unwrap()
        .wait_for_join(&client, &signer, &run.paths.enrollment, &terminal, &join)
        .await
        .unwrap();
    server.finish();

    // Connected Devices got its half once, after being unavailable at first: the
    // recorded view without the vault's token, plus the challenge it signed for.
    let adopted = join.adopted.lock().unwrap().clone();
    assert_eq!(adopted.len(), 1);
    assert_eq!(
        adopted[0],
        json!({
            "status": "pending",
            "enrollment": registered["enrollment"],
            "device_enrollment_token": registered["device_enrollment_token"],
            "challenge_id": body(replay.case("pair challenge"), "reply")["challenge_id"],
        })
    );
    assert!(!adopted[0].to_string().contains(machine_token));
    assert_eq!(
        join.status_calls.get(),
        2,
        "asked after hand-over, until active"
    );
    let collected = body(replay.case("after approval: machine collect"), "reply");
    assert_eq!(
        Machine::load(&run.paths.machine).unwrap().key_id.as_deref(),
        collected["key_id"].as_str()
    );
    assert!(enrollment_state::load(&run.paths.enrollment)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn a_waiting_request_is_shown_once_and_again_only_when_it_changes() {
    let replay = Replay {
        flow: flow(),
        mode: "enforced",
    };
    let registered = replay.registered();
    let enrollment_id = registered["enrollment"]["enrollment_id"].as_str().unwrap();
    let machine_token = registered["machine_enrollment_token"].as_str().unwrap();
    // The service can move the date in either direction without changing state_version.
    let mut waiting = registered["enrollment"].clone();
    let first_date = machine::now_ms() + 48 * 3_600_000;
    let later_date = first_date + 5 * 24 * 3_600_000;
    let revised_date = first_date + 90 * 60_000;
    waiting["activate_after_ms"] = json!(first_date.to_string());
    let mut later = waiting.clone();
    later["activate_after_ms"] = json!(later_date.to_string());
    let mut revised = waiting.clone();
    revised["activate_after_ms"] = json!(revised_date.to_string());
    let mut held = revised.clone();
    held["automatic_hold"] = json!("security_email_unavailable");
    let mut cancelled = waiting.clone();
    cancelled["state"] = json!("cancelled");
    let polls = [
        &waiting, &waiting, &waiting, &later, &later, &revised, &revised, &held, &held, &cancelled,
    ];
    let mut steps = vec![
        (replay.case("pair challenge").clone(), None),
        (replay.case("pair").clone(), None),
    ];
    steps.extend(polls.map(|view| status_step(enrollment_id, machine_token, view)));
    let server = Recorded::new(steps);
    let run = run_dir();
    let join = replay.join(false, vec!["pending"]);
    register(&replay, &server.base, &join, &run).await.unwrap();

    let client = AccountClient::new(&server.base).unwrap();
    let signer = VectorSigner(seed(
        replay.computer()["machine_ed25519_seed_hex"]
            .as_str()
            .unwrap(),
    ));
    let reader = Reader::default();
    let before = machine::now_ms();
    let ended = Machine::load(&run.paths.machine)
        .unwrap()
        .wait_for_join(&client, &signer, &run.paths.enrollment, &reader, &join)
        .await;
    assert!(matches!(ended, Err(machine::Error::EnrollmentDeclined)));
    let note: Value = serde_json::from_slice(
        &std::fs::read(run.paths.machine.with_file_name("enrollment-cooldown.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(note["account"], registered["enrollment"]["account"]);
    let until = note["until_ms"].as_u64().unwrap();
    let day = 24 * 60 * 60 * 1000;
    // The status reply only says when to poll. The cancellation itself starts the usual wait.
    assert!((before + day..=machine::now_ms() + day).contains(&until));
    server.finish();

    let shown = reader.0.lock().unwrap();
    let [first, delayed, earlier, second] = shown.as_slice() else {
        panic!("shown {} times: {shown:?}", shown.len());
    };
    assert!(first.starts_with("Approve this computer on another device of yours.\n  Code: "));
    assert!(first.contains("\n  No other device? It turns on by itself at "));
    for (line, date) in [
        (first, first_date),
        (delayed, later_date),
        (earlier, revised_date),
    ] {
        assert!(line.contains(&cortexkit_account_cli::notice::local_moment(date)));
    }
    assert!(second.contains("\n  No other device? Waiting alone isn't enough, because"));
    assert!(!second.contains("by itself at"), "{second}");
}

#[tokio::test]
async fn an_active_pair_waits_for_connected_devices_before_the_vault_key_collects() {
    let replay = Replay {
        flow: flow(),
        mode: "off",
    };
    let registered = replay.registered();
    assert_eq!(registered["status"], "active");
    let enrollment_id = registered["enrollment"]["enrollment_id"].as_str().unwrap();
    let machine_token = registered["machine_enrollment_token"].as_str().unwrap();
    // Mode off activates at once, but Connected Devices is unavailable on the first
    // poll: the vault key must not collect until its half has been handed over.
    let server = Recorded::new(vec![
        (replay.case("pair challenge").clone(), None),
        (replay.case("pair").clone(), None),
        status_step(enrollment_id, machine_token, &registered["enrollment"]),
        status_step(enrollment_id, machine_token, &registered["enrollment"]),
        (replay.case("machine collect challenge").clone(), None),
        (replay.case("machine collect").clone(), None),
    ]);
    let run = run_dir();
    let join = replay.join(true, vec!["active"]);
    register(&replay, &server.base, &join, &run).await.unwrap();
    let client = AccountClient::new(&server.base).unwrap();
    let signer = VectorSigner(seed(
        replay.computer()["machine_ed25519_seed_hex"]
            .as_str()
            .unwrap(),
    ));
    Machine::load(&run.paths.machine)
        .unwrap()
        .wait_for_join(
            &client,
            &signer,
            &run.paths.enrollment,
            &Patient::new(),
            &join,
        )
        .await
        .unwrap();
    server.finish();
    assert_eq!(join.adopted.lock().unwrap()[0]["status"], "active");
    assert!(Machine::load(&run.paths.machine).unwrap().key_id.is_some());
}

#[tokio::test]
async fn a_lost_reply_is_recovered_by_resending_the_saved_bytes() {
    let replay = Replay {
        flow: flow(),
        mode: "off",
    };
    // Both sends of the registration lose their reply, so the run cannot tell whether
    // it committed. The saved body is then resent by itself, as a later `ck account
    // login` does, and must equal the recorded byte-for-byte retry the server answers.
    let mut retried = replay.case("pair retried byte for byte").clone();
    let recorded_bytes = retried["request"]["body"].as_str().unwrap().to_owned();
    retried["exact_body"] = json!(true);
    let server = Recorded::new(vec![
        (replay.case("pair challenge").clone(), None),
        (replay.case("pair").clone(), Some((0, String::new()))),
        (replay.case("pair").clone(), Some((0, String::new()))),
        (retried, None),
    ]);
    let run = run_dir();
    let join = replay.join(false, vec!["pending"]);
    let error = register(&replay, &server.base, &join, &run)
        .await
        .err()
        .unwrap();
    assert!(error.may_be_committed(), "{error}");
    let mut saved = enrollment_state::load_registration(&run.registration)
        .unwrap()
        .expect("the body is saved before it is sent");
    assert_eq!(
        serde_json::from_str::<Value>(&saved.body).unwrap(),
        body(replay.case("pair retried byte for byte"), "request")
    );
    // The byte ordering in the server recording differs from a Value serialization.
    // Use those recorded bytes as a journal from a prior CLI run to exercise replay
    // independently of how the current CLI serializes a fresh registration.
    saved.body = zeroize::Zeroizing::new(recorded_bytes);
    let replaced = saved.clone();
    let saved = enrollment_state::save_registration(&run.registration, saved).unwrap();
    enrollment_state::clear_registration(&run.registration, &replaced).unwrap();
    assert_eq!(
        enrollment_state::load_registration(&run.registration)
            .unwrap()
            .unwrap()
            .write_id,
        saved.write_id
    );
    let client = AccountClient::new(&server.base).unwrap();
    let rendezvous = pair_login::Rendezvous::new(&server.base).unwrap();
    let Resent::Registered(pending) = pair_login::send_registration(
        &client,
        &rendezvous,
        &join,
        &saved,
        &run.paths,
        &run.registration,
    )
    .await
    .unwrap() else {
        panic!("the service answered the repeat with the stored registration");
    };
    server.finish();
    assert_eq!(join.cancels.get(), 0);
    assert_eq!(
        join.copies.get(),
        1,
        "asked for the challenge, not for a repeat"
    );
    assert_eq!(
        pending.device_id,
        replay.registered()["enrollment"]["enrollment_id"]
    );
    assert!(enrollment_state::load_registration(&run.registration)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn a_saved_registration_is_too_late_only_outside_its_24_hours() {
    let replay = Replay {
        flow: flow(),
        mode: "off",
    };
    let server = Recorded::new(vec![
        (replay.case("pair challenge").clone(), None),
        (replay.case("pair").clone(), Some((0, String::new()))),
        (replay.case("pair").clone(), Some((0, String::new()))),
    ]);
    let run = run_dir();
    let join = replay.join(false, vec!["pending"]);
    register(&replay, &server.base, &join, &run)
        .await
        .err()
        .unwrap();
    server.finish();
    let now = machine::now_ms();
    let day = enrollment_state::PAIR_RETRY_WINDOW_MS;
    for (saved_at_ms, too_late) in [
        (now, false),
        (now - day + 60_000, false),
        (now - day, true),
        // The clock was set back, which doesn't say that a day has passed.
        (now + 60_000, false),
    ] {
        let mut saved = enrollment_state::load_registration(&run.registration)
            .unwrap()
            .unwrap();
        saved.saved_at_ms = saved_at_ms;
        assert_eq!(saved.is_too_late(), too_late, "{saved_at_ms}");
    }
}

/// The first two sends of the registration lose their reply. `later` answers what comes after.
async fn lost_request(
    replay: &Replay,
    later: Vec<(Value, Option<(u16, String)>)>,
) -> (Run, Recorded, RecordedJoin) {
    let mut steps = vec![
        (replay.case("pair challenge").clone(), None),
        (replay.case("pair").clone(), Some((0, String::new()))),
        (replay.case("pair").clone(), Some((0, String::new()))),
    ];
    steps.extend(later);
    let server = Recorded::new(steps);
    let run = run_dir();
    let join = replay.join(false, vec!["pending"]);
    let error = register(replay, &server.base, &join, &run)
        .await
        .err()
        .unwrap();
    assert!(error.may_be_committed(), "{error}");
    (run, server, join)
}

/// Makes the saved registration `age_ms` old.
fn saved_before(run: &Run, age_ms: u64) -> enrollment_state::PairRegistration {
    let mut saved = enrollment_state::load_registration(&run.registration)
        .unwrap()
        .unwrap();
    saved.saved_at_ms = machine::now_ms() - age_ms;
    enrollment_state::save_registration(&run.registration, saved).unwrap()
}

fn refusal_step(replay: &Replay, status: u16, code: &str) -> (Value, Option<(u16, String)>) {
    let body = json!({"error": code}).to_string();
    (replay.case("pair").clone(), Some((status, body)))
}

/// The service forgets an answer after 24 hours, and that time can end while the repeat is on its
/// way. Its refusal then proves nothing, so the request stays, together with its keys.
#[tokio::test]
async fn a_refusal_that_is_read_after_the_24_hours_proves_nothing() {
    for (status, code) in [(401, "auth_failed"), (403, "signin_context_required")] {
        for late in [true, false] {
            let replay = Replay {
                flow: flow(),
                mode: "off",
            };
            let refusal = refusal_step(&replay, status, code);
            let (run, server, join) = lost_request(&replay, vec![refusal]).await;
            let day = enrollment_state::PAIR_RETRY_WINDOW_MS;
            let saved = saved_before(&run, if late { day } else { 0 });
            join.before_hand_over.set((!late).then_some("none"));
            let sent = pair_login::send_registration(
                &AccountClient::new(&server.base).unwrap(),
                &pair_login::Rendezvous::new(&server.base).unwrap(),
                &join,
                &saved,
                &run.paths,
                &run.registration,
            )
            .await
            .unwrap();
            server.finish();
            let Resent::StartAgain(ended) = sent else {
                panic!("{code}: the refusal is final for this request");
            };
            let expected = if late {
                pair_login::Ended::Unknown
            } else {
                pair_login::Ended::NotReceived
            };
            assert_eq!(ended, expected, "{code}");
            assert_eq!(run.registration.exists(), late, "{code}");
            assert_eq!(join.cancels.get(), usize::from(!late), "{code}");
        }
    }
}

/// An earlier request with the same keys can be in the account although its answer never came.
/// A refusal that is only about the new sign-in doesn't settle that one, so the keys stay needed.
#[tokio::test]
async fn a_new_request_settles_an_earlier_one_only_if_the_answer_is_about_the_keys() {
    for (status, code, settled) in [
        (409, "account_deletion_pending", false),
        (401, "auth_failed", false),
        (409, "enroll_conflict", true),
        (409, "key_limit", true),
        (403, "account_deleted", true),
    ] {
        let replay = Replay {
            flow: flow(),
            mode: "off",
        };
        let again = vec![
            (replay.case("pair challenge").clone(), None),
            refusal_step(&replay, status, code),
        ];
        let (run, server, join) = lost_request(&replay, again).await;
        let earlier = saved_before(&run, enrollment_state::PAIR_RETRY_WINDOW_MS);
        let error = register(&replay, &server.base, &join, &run)
            .await
            .err()
            .unwrap();
        server.finish();
        let held = code == "account_deletion_pending";
        assert_eq!(error.may_be_committed(), held, "{code}: {error}");
        let left = enrollment_state::load_registration(&run.registration).unwrap();
        assert_eq!(left.is_none(), settled, "{code}");
        if let Some(left) = left {
            // The new request is saved in its place, but no younger than the earlier one.
            assert_ne!(left.write_id, earlier.write_id);
            assert_eq!(left.saved_at_ms, earlier.saved_at_ms);
            assert!(left.is_too_late());
        }
    }
}

#[tokio::test]
async fn a_challenge_for_other_keys_is_refused_before_the_vault_key_signs() {
    let replay = Replay {
        flow: flow(),
        mode: "off",
    };
    let mut challenge = replay.case("pair challenge").clone();
    let mut reply = body(&challenge, "reply");
    reply["metadata_sha256"] = json!("00".repeat(32));
    challenge["reply"]["body"] = json!(reply.to_string());
    let server = Recorded::new(vec![(challenge, None)]);
    let run = run_dir();
    let join = replay.join(false, vec!["pending"]);
    let error = register(&replay, &server.base, &join, &run)
        .await
        .err()
        .unwrap();
    server.finish();
    assert!(matches!(error, pair_login::PairError::Mismatch), "{error}");
    assert!(enrollment_state::load_registration(&run.registration)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn a_later_run_after_the_vault_key_is_in_only_waits_for_connected_devices() {
    let replay = Replay {
        flow: flow(),
        mode: "off",
    };
    let registered = replay.registered();
    let enrollment_id = registered["enrollment"]["enrollment_id"].as_str().unwrap();
    let machine_token = registered["machine_enrollment_token"].as_str().unwrap();
    // First run: the vault key is collected, but Connected Devices then says that the
    // account can't go on for now, so the run ends with the join still open.
    let server = Recorded::new(vec![
        (replay.case("pair challenge").clone(), None),
        (replay.case("pair").clone(), None),
        status_step(enrollment_id, machine_token, &registered["enrollment"]),
        (replay.case("machine collect challenge").clone(), None),
        (replay.case("machine collect").clone(), None),
        // The later run asks whether the collected key still works.
        token_challenge_step(&registered["enrollment"]),
        exchange_step(
            "/v1/machine/token",
            &registered["enrollment"]["machine"]["key_id"],
            json!({"jwt": "worker.account.jwt"}),
        ),
    ]);
    let run = run_dir();
    let join = replay.join(false, vec!["pending", "account-held"]);
    register(&replay, &server.base, &join, &run).await.unwrap();
    let client = AccountClient::new(&server.base).unwrap();
    let signer = VectorSigner(seed(
        replay.computer()["machine_ed25519_seed_hex"]
            .as_str()
            .unwrap(),
    ));
    let error = Machine::load(&run.paths.machine)
        .unwrap()
        .wait_for_join(
            &client,
            &signer,
            &run.paths.enrollment,
            &Patient::new(),
            &join,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(
        TerminalRefusal::from_error(&error),
        Some(TerminalRefusal::Pending)
    );
    let stored = enrollment_state::load(&run.paths.enrollment)
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.pair.as_ref().unwrap().collected_key_id,
        stored.target_machine_key_id
    );
    assert!(Machine::load(&run.paths.machine).unwrap().key_id.is_none());

    // A later run does not re-collect once the result is durable. It still checks
    // the issuer before asking Connected Devices to finish, and the key before it is done.
    let later = replay.join(false, vec!["active"]);
    // Connected Devices kept the join it adopted in the first run, so its status
    // names that enrollment and account.
    let kept = join.adopted.lock().unwrap().last().cloned().unwrap();
    later.adopted.lock().unwrap().push(kept);
    Machine::load(&run.paths.machine)
        .unwrap()
        .wait_for_join(
            &client,
            &signer,
            &run.paths.enrollment,
            &Patient::new(),
            &later,
        )
        .await
        .unwrap();
    server.finish();
    assert_eq!(later.status_calls.get(), 1);
    assert!(enrollment_state::load(&run.paths.enrollment)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn an_answered_refusal_keeps_nothing_to_resend() {
    let replay = Replay {
        flow: flow(),
        mode: "off",
    };
    let server = Recorded::new(vec![
        (replay.case("pair challenge").clone(), None),
        (
            replay.case("pair").clone(),
            Some((401, json!({"error": "auth_failed"}).to_string())),
        ),
    ]);
    let run = run_dir();
    let join = replay.join(false, vec!["pending"]);
    let error = register(&replay, &server.base, &join, &run)
        .await
        .err()
        .unwrap();
    server.finish();
    // Nothing reached the account, so the caller drops Connected Devices' staged keys
    // and no saved body would be resent into the same refusal.
    assert!(!error.may_be_committed(), "{error}");
    assert!(enrollment_state::load_registration(&run.registration)
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn deleted_or_pending_account_is_terminal_at_push_pair_registration() {
    for (http, code, terminal) in [
        (403, "account_deleted", TerminalRefusal::Deleted),
        (409, "account_deletion_pending", TerminalRefusal::Pending),
    ] {
        let replay = Replay {
            flow: flow(),
            mode: "off",
        };
        let server = Recorded::new(vec![
            (replay.case("pair challenge").clone(), None),
            (
                replay.case("pair").clone(),
                Some((http, json!({"error":code}).to_string())),
            ),
        ]);
        let run = run_dir();
        let join = replay.join(false, vec!["pending"]);
        let error = register(&replay, &server.base, &join, &run)
            .await
            .err()
            .unwrap();
        assert_eq!(TerminalRefusal::from_error(&error), Some(terminal));
        assert!(!error.may_be_committed());
        assert!(enrollment_state::load_registration(&run.registration)
            .unwrap()
            .is_none());
        server.finish();
    }
}

#[tokio::test]
async fn a_status_for_another_account_is_not_taken_as_this_pair_finishing() {
    let replay = Replay {
        flow: flow(),
        mode: "off",
    };
    let registered = replay.registered();
    let enrollment_id = registered["enrollment"]["enrollment_id"].as_str().unwrap();
    let machine_token = registered["machine_enrollment_token"].as_str().unwrap();
    let server = Recorded::new(vec![
        (replay.case("pair challenge").clone(), None),
        (replay.case("pair").clone(), None),
        // The account still has the request, so it stays saved.
        status_step(enrollment_id, machine_token, &registered["enrollment"]),
    ]);
    let run = run_dir();
    let join = replay.join(false, vec!["active-elsewhere"]);
    register(&replay, &server.base, &join, &run).await.unwrap();
    let signer = VectorSigner(seed(
        replay.computer()["machine_ed25519_seed_hex"]
            .as_str()
            .unwrap(),
    ));
    let error = Machine::load(&run.paths.machine)
        .unwrap()
        .wait_for_join(
            &AccountClient::new(&server.base).unwrap(),
            &signer,
            &run.paths.enrollment,
            &Patient::new(),
            &join,
        )
        .await
        .err()
        .unwrap();
    server.finish();
    assert!(matches!(error, Error::JoinUnreadable), "{error}");
}

/// An active status that names no enrollment and no account could be any join's, so it
/// can't finish this pair either.
#[tokio::test]
async fn an_active_status_naming_no_enrollment_is_not_taken_as_this_pair_finishing() {
    let replay = Replay {
        flow: flow(),
        mode: "off",
    };
    let registered = replay.registered();
    let enrollment_id = registered["enrollment"]["enrollment_id"].as_str().unwrap();
    let machine_token = registered["machine_enrollment_token"].as_str().unwrap();
    let server = Recorded::new(vec![
        (replay.case("pair challenge").clone(), None),
        (replay.case("pair").clone(), None),
        // The account still has the request, so it stays saved.
        status_step(enrollment_id, machine_token, &registered["enrollment"]),
    ]);
    let run = run_dir();
    let join = replay.join(false, vec!["active-unnamed"]);
    register(&replay, &server.base, &join, &run).await.unwrap();
    let signer = VectorSigner(seed(
        replay.computer()["machine_ed25519_seed_hex"]
            .as_str()
            .unwrap(),
    ));
    let error = Machine::load(&run.paths.machine)
        .unwrap()
        .wait_for_join(
            &AccountClient::new(&server.base).unwrap(),
            &signer,
            &run.paths.enrollment,
            &Patient::new(),
            &join,
        )
        .await
        .err()
        .unwrap();
    server.finish();
    assert!(matches!(error, Error::JoinUnreadable), "{error}");
}
