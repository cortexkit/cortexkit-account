use super::*;
use cortexkit_account_cli::{
    approval::{
        OtherRemovalConfirmation, OtherRemovalError, OtherRemovalRefusal, Principal,
        VerifiedOtherRemoval,
    },
    client::{ClientError, Pause, RemovalEntry, RemovalScope},
    device_transcript::{removal_transcript, RemovalChallenge},
    flow::LoginMethod,
    machine::{self, Handoff},
};
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};

pub(super) const START: &str = "/v1/machine/step-up/start";
pub(super) const CHALLENGE: &str = "/v1/machine/removals/other/challenge";
pub(super) const DECIDE: &str = "/v1/machine/removals/other";
pub(super) const FRESH_BEARER: &str = "local.renewed.machine";
pub(super) const LINKED: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub(super) const SECOND_LINKED: &str =
    "2222222222222222222222222222222222222222222222222222222222222222";

struct CountSigner {
    seed: [u8; 32],
    possession: Cell<usize>,
    removal: Cell<usize>,
    completion: Cell<usize>,
}

impl CountSigner {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            possession: Cell::new(0),
            removal: Cell::new(0),
            completion: Cell::new(0),
        }
    }
}

impl MachineSigner for CountSigner {
    fn public_key(&self) -> Result<String, machine::Error> {
        Ok(public_key(self.seed))
    }

    fn sign(&self, bytes: &[u8]) -> Result<Signature, machine::Error> {
        let counter = if bytes.starts_with(b"cortexkit-machine-removal-authorize|") {
            &self.removal
        } else if bytes.starts_with(b"cortexkit-machine-complete|") {
            &self.completion
        } else {
            &self.possession
        };
        counter.set(counter.get() + 1);
        Ok(Signature {
            key_id: "21fe31dfa154a261".into(),
            public_key_hex: public_key(self.seed),
            signature_hex: hex(&ed25519_dalek::Signer::sign(
                &ed25519_dalek::SigningKey::from_bytes(&self.seed),
                bytes,
            )
            .to_bytes()),
        })
    }
}

fn principal() -> Principal {
    Principal {
        machine: Machine {
            account: ACCOUNT.into(),
            key_id: Some(KEY_ID.into()),
            public_key_hex: public_key(SEED),
            label: "This computer".into(),
            vault_key_id: None,
            enrollment_jti: None,
            signin_method: None,
        },
        jwt: WORKER_JWT.to_owned().into(),
    }
}

fn impact(step: Step, scope: &str, linked: &[&str]) -> Step {
    let mut entries = format!("machine:{OTHER_KEY_ID}");
    for id in linked {
        entries.push_str(&format!(", rendezvous:{id}"));
    }
    step.header("cK-rEmOvAl-ScOpE", scope)
        .header("ck-removal-entries", entries)
}

pub(super) fn jwt(payload: Value) -> String {
    format!("e30.{}.eA", URL_SAFE_NO_PAD.encode(payload.to_string()))
}

struct Ceremony {
    handoff: Handoff,
    code: String,
    port: u16,
    secret: String,
    ephemeral: CountSigner,
    attestation: String,
}

impl Ceremony {
    fn new(expires_at_s: u64) -> Self {
        let handoff = Handoff::loopback().unwrap();
        let listener = handoff.listener.as_ref().unwrap();
        let (port, secret) = (listener.port, listener.secret.clone());
        Self {
            handoff,
            code: machine::random_secret(),
            port,
            secret,
            ephemeral: CountSigner::new([8; 32]),
            attestation: jwt(json!({
                "account": ACCOUNT, "purpose": "step_up", "operation": "machine_revoke_other",
                "aud": "cortexkit-account:step-up:machine_revoke_other",
                "target": {"account": ACCOUNT, "key_id": OTHER_KEY_ID}, "exp": expires_at_s,
            })),
        }
    }

    fn start(&self) -> Step {
        let public = self.ephemeral.public_key().unwrap();
        let (port, secret) = (self.port, self.secret.clone());
        Step::new("POST", START, Value::Null).expect(move |req| {
            assert!(req.bearer() == Some(WORKER_JWT));
            assert!(req.header("CK-Step-Up").is_none());
            assert!(req.body() == &json!({
                "method": "email", "ed25519_pubkey_hex": public, "operation": "machine_revoke_other",
                "target": {"account": ACCOUNT, "key_id": OTHER_KEY_ID}, "mutation_body": {},
                "handoff_mode": "loopback", "loopback_port": port, "handoff_secret": secret,
            }), "wrong start binding");
        }).reply_with(|req| {
            let token = machine::random_secret();
            let host = req.header("host").unwrap();
            json!({
                "flow_id": ENROLLMENT_ID, "open_token": token,
                "approval_url": format!("http://{host}/v1/machine/enroll?flow_id={ENROLLMENT_ID}&open_token={token}"),
                "comparison_phrase": "1234-abcd-ef01", "expires_at_ms": machine::now_ms() + 60_000,
            })
        })
    }

    fn completion(&self) -> Vec<Step> {
        let code = self.code.clone();
        let payload = json!({
            "account": ACCOUNT, "purpose": "machine_complete", "flow_id": ENROLLMENT_ID,
            "key_fingerprint": machine::fingerprint(&self.ephemeral.public_key().unwrap()).unwrap(),
            "completion_code_hash": machine::hash(&machine::raw_secret(&code).unwrap()),
            "signed_in_as": {"method": "email", "email": "synthetic@example.test", "github_login": null},
        });
        let sealed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(payload.to_string()),
            machine::random_secret()
        );
        vec![
            Step::new(
                "POST",
                "/v1/machine/complete/challenge",
                json!({"challenge": sealed, "expires_at_ms": machine::now_ms() + 60_000}),
            )
            .expect(move |req| {
                assert!(req.bearer().is_none());
                assert!(
                    req.body() == &json!({"flow_id": ENROLLMENT_ID, "completion_code": code}),
                    "wrong hand-back binding"
                );
            }),
            Step::new(
                "POST",
                "/v1/machine/complete",
                json!({"attestation": self.attestation}),
            )
            .expect(|req| {
                assert!(req.bearer().is_none());
            }),
        ]
    }

    fn challenge(&self, body: Value) -> Step {
        let attestation = self.attestation.clone();
        Step::new("POST", CHALLENGE, body).expect(move |req| {
            assert!(req.body() == &json!({"target_key_id": OTHER_KEY_ID}));
            assert!(
                req.bearer() == Some(FRESH_BEARER),
                "challenge did not use renewed bearer"
            );
            assert!(
                req.header("CK-Step-Up") == Some(attestation.as_str()),
                "wrong attestation binding"
            );
        })
    }

    fn browser(&self) -> tokio::task::JoinHandle<()> {
        let port = self.port;
        let callback = format!(
            "/machine-enroll/complete?flow={ENROLLMENT_ID}&secret={}&code={}",
            self.secret, self.code
        );
        tokio::task::spawn_blocking(move || {
            assert!(browser_get(port, &callback).starts_with("HTTP/1.1 303"));
            assert!(browser_get(port, "/machine-enroll/done").starts_with("HTTP/1.1 200"));
        })
    }
}

pub(super) fn browser_get(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

pub(super) fn reexchange() -> [Step; 2] {
    [
        Step::new("POST", "/v1/machine/token/challenge", token_challenge()).expect(|req| {
            assert!(req.bearer().is_none());
            assert!(req.body() == &json!({"key_id": KEY_ID, "aud": machine::ACCOUNT_AUD}));
        }),
        Step::new("POST", "/v1/machine/token", json!({"jwt": FRESH_BEARER})).expect(|req| {
            assert!(req.bearer().is_none());
            assert!(req.body()["key_id"] == KEY_ID);
            assert!(req.body()["aud"] == machine::ACCOUNT_AUD);
        }),
    ]
}

pub(super) fn signed_challenge(expires_at_ms: u64) -> RemovalChallenge {
    let target_public = public_key([9; 32]);
    let mut challenge = RemovalChallenge {
        challenge_id: CHALLENGE_ID.into(),
        nonce: NONCE.into(),
        expires_at_ms: expires_at_ms.to_string(),
        account: ACCOUNT.into(),
        lifecycle_generation: "3".into(),
        removal_id: REMOVAL_ID.into(),
        removal_version: "1".into(),
        action: "authorize".into(),
        kind: "revoke".into(),
        target_roster: "machine".into(),
        target_device_id: OTHER_KEY_ID.into(),
        target_approval_generation: "1".into(),
        target_approval_fingerprint: fingerprint(&target_public),
        ed25519_pubkey_hex: target_public,
        x25519_pubkey_hex: None,
        actor_roster: "machine".into(),
        actor_device_id: KEY_ID.into(),
        actor_approval_generation: "9".into(),
        actor_key_id: "-".into(),
        transcript: String::new(),
    };
    challenge.transcript =
        String::from_utf8(removal_transcript(&challenge, KEY_ID).unwrap()).unwrap();
    challenge
}

fn reply(scope: &str, linked: &[&str]) -> Value {
    let mut entries = vec![json!({"roster": "machine", "device_id": OTHER_KEY_ID})];
    entries.extend(
        linked
            .iter()
            .map(|id| json!({"roster": "rendezvous", "device_id": id})),
    );
    json!({"removal": machine_removal("retiring"), "scope": scope, "entries": entries})
}

pub(super) fn decision_step(body: Value, challenge: &RemovalChallenge) -> Step {
    let text = challenge.transcript.clone();
    Step::new("POST", DECIDE, body).expect(move |req| {
        assert!(
            req.bearer() == Some(FRESH_BEARER),
            "decision did not use renewed bearer"
        );
        assert!(req.header("CK-Step-Up").is_none());
        let body = req.body();
        assert!(
            body.as_object().is_some_and(|object| object.len() == 2
                && object.contains_key("challenge_id")
                && object.contains_key("signature")),
            "wrong decision members"
        );
        assert!(body["challenge_id"] == CHALLENGE_ID);
        let signature = machine::unhex(body["signature"].as_str().unwrap(), 64).unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&signature).unwrap();
        assert!(
            signing_key()
                .verifying_key()
                .verify_strict(text.as_bytes(), &signature)
                .is_ok(),
            "invalid decision signature"
        );
    })
}

async fn run(
    steps: impl FnOnce(&Ceremony) -> Vec<Step>,
    confirmation: OtherRemovalConfirmation,
) -> (
    Result<VerifiedOtherRemoval, OtherRemovalError>,
    Vec<Request>,
    usize,
    usize,
) {
    run_ceremony(
        Ceremony::new(machine::now_ms() / 1000 + 300),
        steps,
        confirmation,
    )
    .await
}

async fn run_ceremony(
    ceremony: Ceremony,
    steps: impl FnOnce(&Ceremony) -> Vec<Step>,
    confirmation: OtherRemovalConfirmation,
) -> (
    Result<VerifiedOtherRemoval, OtherRemovalError>,
    Vec<Request>,
    usize,
    usize,
) {
    let server = StandIn::new(steps(&ceremony));
    let signer = CountSigner::new(SEED);
    let principal = principal();
    let target_public = public_key([9; 32]);
    assert_ne!(target_public, principal.machine.public_key_hex);
    let client = server.client();
    let browser = ceremony.browser();
    let started = principal
        .start_other_removal(
            &client,
            OTHER_KEY_ID,
            &target_public,
            &ceremony.ephemeral,
            ceremony.handoff,
            LoginMethod::Email,
        )
        .await
        .unwrap();
    let challenged = tokio::time::timeout(Duration::from_secs(8), started.challenge(&signer, true))
        .await
        .unwrap();
    browser.await.unwrap();
    let result = match challenged {
        Ok(challenged) => challenged.decide(&signer, confirmation).await,
        Err(error) => Err(error),
    };
    assert_eq!(ceremony.ephemeral.completion.get(), 1);
    let requests = server.requests();
    server.finish();
    (
        result,
        requests,
        signer.possession.get(),
        signer.removal.get(),
    )
}

#[tokio::test]
async fn signed_removal_uses_the_challenge_order_and_the_renewed_bearer() {
    let challenge = signed_challenge(machine::now_ms() + 60_000);
    // Both replies describe the same set. The decision must still match challenge order.
    let (result, requests, possession, removal) = run(
        |ceremony| {
            let mut steps = vec![impact(
                ceremony.start(),
                "account",
                &[SECOND_LINKED, LINKED],
            )];
            steps.extend(ceremony.completion());
            steps.extend(reexchange());
            steps.push(impact(
                ceremony.challenge(json!(challenge)),
                "account",
                &[LINKED, SECOND_LINKED],
            ));
            steps.push(decision_step(
                reply("account", &[LINKED, SECOND_LINKED]),
                &challenge,
            ));
            steps
        },
        OtherRemovalConfirmation::NotGiven,
    )
    .await;
    let decision = result.unwrap();
    assert_eq!(decision.removal.state, "retiring");
    assert_eq!(decision.scope, RemovalScope::Account);
    assert_eq!(
        decision.entries,
        [
            RemovalEntry::Machine(OTHER_KEY_ID.into()),
            RemovalEntry::Rendezvous(LINKED.into()),
            RemovalEntry::Rendezvous(SECOND_LINKED.into())
        ]
    );
    assert_eq!((requests.len(), possession, removal), (7, 1, 1));
}

#[tokio::test]
async fn changed_impact_requires_confirmation_to_sign_the_same_challenge() {
    for (confirmed, answer) in [
        (false, OtherRemovalConfirmation::NotGiven),
        (true, OtherRemovalConfirmation::ConfirmedChangedImpact),
    ] {
        let challenge = signed_challenge(machine::now_ms() + 60_000);
        let (result, requests, possession, removal) = run(
            |ceremony| {
                let mut steps = vec![impact(ceremony.start(), "entry", &[])];
                steps.extend(ceremony.completion());
                steps.extend(reexchange());
                steps.push(
                    impact(ceremony.challenge(json!(challenge)), "account", &[LINKED])
                        .header("CK-Last-Approver", "true"),
                );
                if confirmed {
                    steps.push(decision_step(reply("account", &[LINKED]), &challenge));
                }
                steps
            },
            answer,
        )
        .await;
        if confirmed {
            assert_eq!(result.unwrap().scope, RemovalScope::Account);
            assert_eq!((requests.len(), possession, removal), (7, 1, 1));
        } else {
            assert!(matches!(result, Err(OtherRemovalError::NotConfirmed)));
            assert_eq!((requests.len(), possession, removal), (6, 1, 0));
        }
    }
}

#[tokio::test]
async fn a_change_only_to_the_last_approver_warning_requires_a_new_yes() {
    for initially_last in [false, true] {
        let challenge = signed_challenge(machine::now_ms() + 60_000);
        let (result, requests, possession, removal) = run(
            |ceremony| {
                let mut start = impact(ceremony.start(), "account", &[LINKED]);
                let mut asked = impact(ceremony.challenge(json!(challenge)), "account", &[LINKED]);
                if initially_last {
                    start = start.header("CK-Last-Approver", "true");
                } else {
                    asked = asked.header("CK-Last-Approver", "true");
                }
                let mut steps = vec![start];
                steps.extend(ceremony.completion());
                steps.extend(reexchange());
                steps.push(asked);
                steps
            },
            OtherRemovalConfirmation::NotGiven,
        )
        .await;
        assert!(matches!(result, Err(OtherRemovalError::NotConfirmed)));
        assert_eq!((requests.len(), possession, removal), (6, 1, 0));
    }
}

#[tokio::test]
async fn other_removal_never_requests_a_start_for_its_own_key() {
    let server = StandIn::new(vec![]);
    let client = server.client();
    let principal = principal();
    let ephemeral = CountSigner::new([9; 32]);
    let result = principal
        .start_other_removal(
            &client,
            KEY_ID,
            &principal.machine.public_key_hex,
            &ephemeral,
            Handoff::new(true).unwrap(),
            LoginMethod::Email,
        )
        .await;
    assert!(
        server.requests().is_empty(),
        "a self target sent a start request"
    );
    assert!(matches!(result, Err(OtherRemovalError::Invalid)));
    server.finish();
}

#[tokio::test]
async fn bad_start_metadata_never_reaches_browser_or_completion() {
    for (name, headers) in [
        (
            "missing scope",
            vec![("ck-removal-entries", format!("machine:{OTHER_KEY_ID}"))],
        ),
        (
            "missing entries",
            vec![("ck-removal-scope", "entry".into())],
        ),
        (
            "malformed entries",
            vec![
                ("ck-removal-scope", "entry".into()),
                ("ck-removal-entries", format!("machine:{OTHER_KEY_ID},")),
            ],
        ),
        (
            "malformed warning",
            vec![
                ("ck-removal-scope", "entry".into()),
                ("ck-removal-entries", format!("machine:{OTHER_KEY_ID}")),
                ("ck-last-approver", "false".into()),
            ],
        ),
    ] {
        let ceremony = Ceremony::new(machine::now_ms() / 1000 + 300);
        let start = headers
            .into_iter()
            .fold(ceremony.start(), |step, (name, value)| {
                step.header(name, value)
            });
        let server = StandIn::new(vec![start]);
        let client = server.client();
        let principal = principal();
        let target_public = public_key([9; 32]);
        let result = principal
            .start_other_removal(
                &client,
                OTHER_KEY_ID,
                &target_public,
                &ceremony.ephemeral,
                ceremony.handoff,
                LoginMethod::Email,
            )
            .await;
        assert!(matches!(result, Err(OtherRemovalError::Invalid)), "{name}");
        assert_eq!(ceremony.ephemeral.completion.get(), 0);
        assert_eq!(server.requests().len(), 1);
        server.finish();
    }
}

#[tokio::test]
async fn only_an_exact_start_refusal_can_ask_for_a_fresh_key_list() {
    use OtherRemovalRefusal as Row;
    for (status, wire, expected) in [
        (
            401,
            r#"{"error":"machine_revoked"}"#,
            Row::StartMachineRevoked,
        ),
        (
            401,
            r#"{"error":"machine_not_found"}"#,
            Row::StartMachineNotFound,
        ),
        (500, r#"{"error":"machine_revoked"}"#, Row::General),
        (
            401,
            r#"{"error":"machine_revoked","extra":null}"#,
            Row::General,
        ),
        (401, r#"["machine_not_found"]"#, Row::General),
        (405, "not JSON", Row::NotSupported),
    ] {
        let ceremony = Ceremony::new(machine::now_ms() / 1000 + 300);
        let server = StandIn::new(vec![ceremony.start().status(status).raw_reply(wire)]);
        let client = server.client();
        let principal = principal();
        let target_public = public_key([9; 32]);
        let result = principal
            .start_other_removal(
                &client,
                OTHER_KEY_ID,
                &target_public,
                &ceremony.ephemeral,
                ceremony.handoff,
                LoginMethod::Email,
            )
            .await;
        assert!(matches!(result, Err(OtherRemovalError::Refused { row, .. }) if row == expected));
        assert_eq!(ceremony.ephemeral.completion.get(), 0);
        assert_eq!(server.requests().len(), 1);
        server.finish();
    }
}

#[tokio::test]
async fn failed_bearer_renewal_never_sends_challenge_with_earlier_bearer() {
    let (result, requests, possession, removal) = run(
        |ceremony| {
            let mut steps = vec![impact(ceremony.start(), "entry", &[])];
            steps.extend(ceremony.completion());
            steps.push(
                Step::new(
                    "POST",
                    "/v1/machine/token/challenge",
                    json!({"error": "machine_revoked"}),
                )
                .status(401),
            );
            steps
        },
        OtherRemovalConfirmation::NotGiven,
    )
    .await;
    assert!(matches!(result, Err(OtherRemovalError::Machine(_))));
    assert_eq!((requests.len(), possession, removal), (4, 0, 0));
}

#[tokio::test]
async fn only_service_time_decides_whether_a_removal_is_too_late() {
    let challenge = signed_challenge(1_000);
    let (result, requests, possession, removal) = run_ceremony(
        Ceremony::new(1),
        |ceremony| {
            let mut steps = vec![impact(ceremony.start(), "entry", &[])];
            steps.extend(ceremony.completion());
            steps.extend(reexchange());
            steps.push(impact(ceremony.challenge(json!(challenge)), "entry", &[]));
            steps.push(decision_step(reply("entry", &[]), &challenge));
            steps
        },
        OtherRemovalConfirmation::NotGiven,
    )
    .await;
    assert_eq!(result.unwrap().removal.state, "retiring");
    assert_eq!((requests.len(), possession, removal), (7, 1, 1));
}

#[tokio::test]
async fn wrong_challenge_binding_or_headers_never_signs() {
    for mode in [
        "transcript",
        "key",
        "actor",
        "account",
        "target",
        "version",
        "fingerprint",
        "header",
    ] {
        let mut challenge = signed_challenge(machine::now_ms() + 60_000);
        let mut transcript_signer = KEY_ID;
        match mode {
            "key" => {
                challenge.ed25519_pubkey_hex = public_key(SEED);
                challenge.target_approval_fingerprint = fingerprint(&challenge.ed25519_pubkey_hex);
            }
            "actor" => {
                challenge.actor_device_id = OTHER_KEY_ID.into();
                transcript_signer = OTHER_KEY_ID;
            }
            "account" => challenge.account = OTHER_KEY_ID.into(),
            "target" => challenge.target_device_id = KEY_ID.into(),
            "version" => challenge.removal_version = "2".into(),
            "fingerprint" => challenge.target_approval_fingerprint = "a".repeat(64),
            _ => {}
        }
        if mode == "transcript" {
            challenge.transcript.push('\n');
        } else if mode != "fingerprint" {
            // These challenges are internally consistent but not bound to this command.
            challenge.transcript =
                String::from_utf8(removal_transcript(&challenge, transcript_signer).unwrap())
                    .unwrap();
        }
        let (result, requests, possession, removal) = run(
            |ceremony| {
                let mut steps = vec![impact(ceremony.start(), "entry", &[])];
                steps.extend(ceremony.completion());
                steps.extend(reexchange());
                let step = impact(ceremony.challenge(json!(challenge)), "entry", &[]);
                steps.push(if mode == "header" {
                    step.header("ck-removal-scope", "entry")
                } else {
                    step
                });
                steps
            },
            OtherRemovalConfirmation::NotGiven,
        )
        .await;
        assert!(matches!(result, Err(OtherRemovalError::Invalid)), "{mode}");
        assert_eq!((requests.len(), possession, removal), (6, 1, 0), "{mode}");
    }
}

async fn run_decision(
    challenge: &RemovalChallenge,
    final_steps: Vec<Step>,
) -> (
    Result<VerifiedOtherRemoval, OtherRemovalError>,
    Vec<Request>,
) {
    let (result, requests, possession, removal) = run(
        |ceremony| {
            let mut steps = vec![impact(
                ceremony.start(),
                "account",
                &[LINKED, SECOND_LINKED],
            )];
            steps.extend(ceremony.completion());
            steps.extend(reexchange());
            steps.push(impact(
                ceremony.challenge(json!(challenge)),
                "account",
                &[LINKED, SECOND_LINKED],
            ));
            steps.extend(final_steps);
            steps
        },
        OtherRemovalConfirmation::NotGiven,
    )
    .await;
    assert_eq!((possession, removal), (1, 1));
    (
        result,
        requests
            .into_iter()
            .filter(|req| req.path == DECIDE)
            .collect(),
    )
}

#[tokio::test]
async fn lost_decision_repeats_identical_bytes_once() {
    for failure in ["no response", "cut header", "cut success body"] {
        let challenge = signed_challenge(machine::now_ms() + 60_000);
        let decision = reply("account", &[LINKED, SECOND_LINKED]);
        let first = decision_step(Value::Null, &challenge);
        let first = match failure {
            "no response" => first.disconnect(),
            "cut header" => first
                .raw_http_reply("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Len"),
            "cut success body" => first.raw_http_reply(
                "HTTP/1.1 200 OK\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{",
            ),
            _ => unreachable!(),
        };
        let (result, posts) =
            run_decision(&challenge, vec![first, decision_step(decision, &challenge)]).await;
        assert!(result.is_ok(), "{failure}");
        assert_eq!(posts.len(), 2);
        assert!(
            posts[0].raw_body == posts[1].raw_body,
            "repeat changed signed bytes"
        );
    }
}

#[tokio::test]
async fn lost_decision_is_repeatable_even_after_challenge_expiry() {
    let deadline = machine::now_ms() + 4_000;
    let challenge = signed_challenge(deadline);
    let first = decision_step(Value::Null, &challenge)
        .expect(move |req| {
            assert!(req.bearer() == Some(FRESH_BEARER));
            std::thread::sleep(Duration::from_millis(
                deadline.saturating_sub(machine::now_ms()) + 10,
            ));
        })
        .disconnect();
    let repeat =
        decision_step(reply("account", &[LINKED, SECOND_LINKED]), &challenge).expect(move |req| {
            assert!(req.bearer() == Some(FRESH_BEARER));
            assert!(machine::now_ms() >= deadline);
        });
    let (result, posts) = run_decision(&challenge, vec![first, repeat]).await;
    assert!(result.is_ok());
    assert_eq!(posts.len(), 2);
    assert!(
        posts[0].raw_body == posts[1].raw_body,
        "repeat changed signed bytes"
    );
}

#[tokio::test]
async fn only_an_exact_verified_success_is_a_decision() {
    for failure in [
        "cut 409",
        "cut 503",
        "oversized",
        "unparseable",
        "extra",
        "duplicate",
        "escaped duplicate",
        "array",
        "inner array",
        "inner extra",
        "entry array",
        "entry extra",
        "entry duplicate",
        "entry order",
        "linked id",
        "scope",
        "generation",
        "removal id",
        "pending",
    ] {
        let challenge = signed_challenge(machine::now_ms() + 60_000);
        let mut body = reply("account", &[LINKED, SECOND_LINKED]);
        let base = decision_step(Value::Null, &challenge);
        let step = match failure {
            "cut 409" => base.raw_http_reply("HTTP/1.1 409 Conflict\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{"),
            "cut 503" => base.raw_http_reply("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{"),
            "oversized" => base.raw_reply(" ".repeat(1024 * 1024 + 1)),
            "unparseable" => base.raw_reply("{"),
            "duplicate" => base.raw_reply(format!(r#"{{"scope":"account",{}"#, &body.to_string()[1..])),
            "escaped duplicate" => base.raw_reply(format!(r#"{{"scop\u0065":"account",{}"#, &body.to_string()[1..])),
            "entry duplicate" => base.raw_reply(body.to_string().replace("\"roster\":\"machine\"", "\"roster\":\"machine\",\"roster\":\"machine\"")),
            _ => {
                match failure {
                    "array" => body = json!([body["removal"], body["scope"], body["entries"]]),
                    "extra" => body["extra"] = Value::Null,
                    "inner array" => body["removal"] = json!([body["removal"]]),
                    "inner extra" => body["removal"]["extra"] = Value::Null,
                    "entry array" => body["entries"][0] = json!(["machine", OTHER_KEY_ID]),
                    "entry extra" => body["entries"][0]["extra"] = Value::Null,
                    "entry order" => body["entries"].as_array_mut().unwrap().swap(1, 2),
                    "linked id" => body["entries"][1]["device_id"] = json!("0".repeat(64)),
                    "scope" => body["scope"] = json!("entry"),
                    "generation" => body["removal"]["target_approval_generation"] = json!("2"),
                    "removal id" => body["removal"]["removal_id"] = json!(MERGE_ID),
                    "pending" => body["removal"]["state"] = json!("pending"),
                    _ => unreachable!(),
                }
                base.raw_reply(body.to_string())
            }
        };
        let (result, posts) = run_decision(&challenge, vec![step]).await;
        if failure == "cut 409" {
            assert!(matches!(
                result,
                Err(OtherRemovalError::Refused {
                    row: OtherRemovalRefusal::General,
                    ..
                })
            ));
        } else {
            assert!(
                matches!(result, Err(OtherRemovalError::Uncertain)),
                "{failure}"
            );
        }
        assert_eq!(posts.len(), 1, "{failure}");
    }
}

#[tokio::test]
async fn decision_rejects_more_or_fewer_entries_after_a_matching_prefix() {
    let challenge = signed_challenge(machine::now_ms() + 60_000);
    let extra = "3333333333333333333333333333333333333333333333333333333333333333";
    for linked in [&[LINKED][..], &[LINKED, SECOND_LINKED, extra]] {
        let decision = decision_step(reply("account", linked), &challenge);
        let (result, posts) = run_decision(&challenge, vec![decision]).await;
        assert!(
            matches!(result, Err(OtherRemovalError::Uncertain)),
            "entry count {} was accepted",
            linked.len() + 1
        );
        assert_eq!(posts.len(), 1);
    }
}

#[tokio::test]
async fn decision_refusal_checks_status_and_exact_envelope() {
    use OtherRemovalRefusal as Row;
    for (status, wire, expected) in [
        (409, r#"{"error":"removal_changed"}"#, Some(Row::Changed)),
        (
            404,
            r#"{"error":"target_not_found"}"#,
            Some(Row::TargetNotFound),
        ),
        (
            401,
            r#"{"error":"machine_revoked"}"#,
            Some(Row::MachineRevoked),
        ),
        (405, "<html>not supported</html>", Some(Row::NotSupported)),
        (405, "", Some(Row::NotSupported)),
        (409, r#"{"error":"approver_changed"}"#, Some(Row::General)),
        (503, r#"{"error":"approver_changed"}"#, None),
        (
            403,
            r#"{"error":"step_up_required"}"#,
            Some(Row::ConfirmationInvalid),
        ),
        (
            409,
            r#"{"error":"challenge_spent"}"#,
            Some(Row::ConfirmationSpent),
        ),
        (
            503,
            r#"{"error":"approval_unavailable","retry_after_s":12}"#,
            Some(Row::General),
        ),
        (
            503,
            r#"{"error":"account_check_unavailable"}"#,
            Some(Row::General),
        ),
        (
            503,
            r#"{"error":"account_check_unavailable","retry_after_s":12}"#,
            None,
        ),
        (
            503,
            r#"{"error":"approval_unavailable","retry_after_s":null}"#,
            None,
        ),
        (
            503,
            r#"{"error":"approval_unavailable","retry_after_s":-1}"#,
            None,
        ),
        (503, r#"{"error":"removal_changed"}"#, None),
        (500, r#"{"error":"target_not_found"}"#, None),
        (302, r#"{"error":"target_not_found"}"#, None),
        (
            404,
            r#"{"error":"target_not_found","extra":null}"#,
            Some(Row::General),
        ),
        (
            404,
            r#"{"error":"target_not_found","\u0065rror":"target_not_found"}"#,
            Some(Row::General),
        ),
        (404, r#"["target_not_found"]"#, Some(Row::General)),
        (400, r#"{"error":"challenge_spent"}"#, Some(Row::General)),
    ] {
        let challenge = signed_challenge(machine::now_ms() + 60_000);
        let step = decision_step(Value::Null, &challenge)
            .status(status)
            .raw_reply(wire);
        let (result, posts) = run_decision(&challenge, vec![step]).await;
        assert_eq!(posts.len(), 1);
        match (result, expected) {
            (Err(OtherRemovalError::Uncertain), None) => {}
            (
                Err(OtherRemovalError::Refused {
                    row,
                    error: ClientError::Api { code, pause, .. },
                }),
                Some(expected),
            ) => {
                assert_eq!(row, expected);
                if wire.contains("approval_unavailable") {
                    assert_eq!(pause, Some(Pause(12)));
                }
                if wire.contains("approver_changed") {
                    assert_eq!(code, "approver_changed");
                }
                if status == 400 || (status == 404 && expected == Row::General) {
                    assert_eq!(code, "http_error");
                }
            }
            _ => panic!("wrong outcome for HTTP {status} refusal"),
        }
    }
}

#[tokio::test]
async fn a_refusal_on_repeat_is_uncertain_even_with_a_terminal_refusal() {
    use cortexkit_account_cli::deletion::TerminalRefusal;
    for (lose_first, status, code) in [
        (true, 404, "target_not_found"),
        (true, 403, "account_deleted"),
        (true, 409, "account_deletion_pending"),
        (false, 403, "account_deleted"),
        (false, 409, "account_deletion_pending"),
    ] {
        let challenge = signed_challenge(machine::now_ms() + 60_000);
        let mut steps = vec![];
        if lose_first {
            steps.push(decision_step(Value::Null, &challenge).disconnect());
        }
        steps.push(decision_step(json!({"error":code}), &challenge).status(status));
        let (result, posts) = run_decision(&challenge, steps).await;
        assert_eq!(posts.len(), if lose_first { 2 } else { 1 });
        match (lose_first, status, result) {
            (true, 404, Err(OtherRemovalError::Uncertain))
            | (true, 403, Err(OtherRemovalError::UncertainTerminal(TerminalRefusal::Deleted)))
            | (true, 409, Err(OtherRemovalError::UncertainTerminal(TerminalRefusal::Pending)))
            | (false, 403, Err(OtherRemovalError::Terminal(TerminalRefusal::Deleted)))
            | (false, 409, Err(OtherRemovalError::Terminal(TerminalRefusal::Pending))) => {}
            _ => panic!("wrong uncertainty or terminal identity for HTTP {status}"),
        }
    }
}
