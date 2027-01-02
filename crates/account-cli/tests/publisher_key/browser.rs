use super::{catalog_claim::*, *};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_account_cli::{
    client::ClientError,
    machine::{self, CatalogCompletion, HandBack, Start, ACCOUNT_AUD},
    machine_signer::{MachineSigner, Signature as MachineSignature},
};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use std::{
    net::TcpStream,
    sync::{Arc, Mutex},
};
use support::{ACCOUNT, MACHINE_ID};
use zeroize::Zeroizing;

pub(super) const COMPUTER_TOKEN: &str = "opaque.machine-token-not-for-output.signature";
const CODE: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM";
pub(super) const OTHER_ACCOUNT: &str = "01K00000000000000000000081";
const CLAIM_TOKEN: &str = "<claim_attestation>";
const HUMAN_TOKEN: &str = "<account_jwt>";
const ACCOUNT_RECORDING: &str = include_str!("../fixtures/publisher-name-v1/account.json");
const CATALOG_RECORDING: &str = include_str!("../fixtures/publisher-name-v1/catalog.json");

fn recordings(source: &'static str) -> &'static [Value] {
    static ACC: OnceLock<Value> = OnceLock::new();
    static CAT: OnceLock<Value> = OnceLock::new();
    let cache = if source == ACCOUNT_RECORDING {
        &ACC
    } else {
        &CAT
    };
    cache.get_or_init(|| serde_json::from_str(source).unwrap())["cases"]
        .as_array()
        .unwrap()
}

fn recorded(source: &'static str, name: &str) -> &'static Value {
    recordings(source)
        .iter()
        .find(|item| item["name"] == name)
        .unwrap_or_else(|| panic!("missing {name}"))
}

fn body(message: &Value) -> Value {
    serde_json::from_str(message["body"].as_str().unwrap()).unwrap()
}

pub(super) fn save_enrollment(vault: &Vault) {
    support::machine()
        .save(
            &vault
                .root
                .path()
                .join("state/cortexkit/account/machine.json"),
        )
        .unwrap();
}

pub(super) fn link(base: &str, method: &str) -> Value {
    let reply = body(&recorded(ACCOUNT_RECORDING, "publisher:listener:start")["reply"]);
    let url =
        reply["approval_url"]
            .as_str()
            .unwrap()
            .replacen("https://account.cortexkit.io", base, 1);
    json!({"comparison_phrase": reply["comparison_phrase"], "event": "link", "method": method,
        "sensitive": true, "step": "sign_in", "url": url})
}

fn seal(payload: &Value) -> String {
    format!("{}.{CODE}", URL_SAFE_NO_PAD.encode(payload.to_string()))
}

fn exchange() -> Vec<Step> {
    let challenge = seal(
        &json!({"purpose": "worker_token", "account": ACCOUNT, "key_id": MACHINE_ID, "aud": ACCOUNT_AUD}),
    );
    let unsigned = json!({"key_id": MACHINE_ID, "aud": ACCOUNT_AUD});
    let signature = support::key().sign(format!("cortexkit-device-auth|v1|account.cortexkit.io|{ACCOUNT}|{MACHINE_ID}|{challenge}|{ACCOUNT_AUD}").as_bytes());
    let signed = json!({"key_id": MACHINE_ID, "aud": ACCOUNT_AUD, "challenge": challenge, "sig_hex": machine::hex(&signature.to_bytes())});
    vec![
        Step::new(
            "POST",
            "/v1/machine/token/challenge",
            json!({"challenge": challenge, "expires_at_ms": 1800000300000u64}),
        )
        .expect(move |req| {
            assert!(req.bearer().is_none());
            assert_eq!(req.body(), &unsigned);
        }),
        Step::new("POST", "/v1/machine/token", json!({"jwt": COMPUTER_TOKEN})).expect(move |req| {
            assert!(req.bearer().is_none());
            assert_eq!(req.body(), &signed);
        }),
    ]
}

pub(super) enum Completion {
    Key,
    Claim { recovery: bool },
    MissingFollowup,
    Declined,
    OtherAccount,
    ReflectedHandoffSecret,
}

pub(super) fn steps(
    scope: &str,
    method: &'static str,
    methods: Option<&[&str]>,
    completion: Completion,
) -> Vec<Step> {
    let mut steps = exchange();
    if let Some(methods) = methods {
        let methods: Vec<_> = methods
            .iter()
            .map(|kind| json!({"kind":kind,"label":"Vector identity"}))
            .collect();
        steps.push(Step::new("GET", "/v1/machine/account", json!({"account_id": ACCOUNT, "created_at_ms": 1800000000000u64, "methods": methods}))
            .expect(|req| assert_eq!(req.bearer(), Some(COMPUTER_TOKEN))));
    }
    let vector = match completion {
        Completion::Claim { recovery: true } => "claim+recover_key",
        Completion::Claim { recovery: false } | Completion::MissingFollowup => "claim+first_key",
        _ => "first_key",
    };
    let capture = Arc::new(Mutex::new(String::new()));
    let started = Arc::clone(&capture);
    let mut expected = body(
        &recorded(
            ACCOUNT_RECORDING,
            &format!("publisher:personal:{vector}:start"),
        )["request"],
    );
    expected["method"] = json!(method);
    expected["handoff_mode"] = json!("loopback");
    expected["target"]["catalog_binding"]["scope"] = json!(scope);
    if vector.starts_with("claim+") {
        expected["target"]["catalog_followup_binding"]["scope"] = json!(scope);
    }
    let start_record = recorded(ACCOUNT_RECORDING, "publisher:listener:start");
    let start_reply = body(&start_record["reply"]);
    let flow = start_reply["flow_id"].as_str().unwrap().to_owned();
    let returned_flow = flow.clone();
    let declined = matches!(completion, Completion::Declined);
    let reflected = matches!(completion, Completion::ReflectedHandoffSecret);
    steps.push(Step::new("POST", start_record["request"]["path"].as_str().unwrap(), Value::Null)
        .reply_with(move |req| {
            assert_eq!(req.bearer(), Some(COMPUTER_TOKEN), "step-up must use this computer's token");
            let body = req.body();
            let public = body["ed25519_pubkey_hex"].as_str().unwrap();
            assert_ne!(public, PUBLIC, "the handoff key must not be the vault key");
            machine::unhex(public, 32).unwrap();
            *started.lock().unwrap() = public.to_owned();
            let port = u16::try_from(body["loopback_port"].as_u64().unwrap()).unwrap();
            let secret = body["handoff_secret"].as_str().unwrap();
            assert_eq!(machine::raw_secret(secret).unwrap().len(), 32);
            let mut expected = expected.clone();
            expected["ed25519_pubkey_hex"] = json!(public);
            expected["handoff_secret"] = json!(secret);
            expected["loopback_port"] = json!(port);
            assert_eq!(body, &expected, "step-up request differs from the recording");
            let result = if declined {
                let location = recorded(ACCOUNT_RECORDING, "publisher:listener:cancel")["reply"]["headers"]["location"].as_str().unwrap();
                reqwest::Url::parse(location).unwrap().query_pairs().find(|(name, _)| name == "error").map(|(name, value)| format!("{name}={value}")).unwrap()
            } else {
                format!("code={CODE}")
            };
            let host = format!("127.0.0.1:{port}");
            let mut browser = TcpStream::connect(&host).unwrap();
            write!(browser, "GET /machine-enroll/complete?flow={returned_flow}&secret={secret}&{result} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
            let mut reply = start_reply.clone();
            let origin = format!("http://{}", req.header("host").unwrap());
            if reflected {
                reply["open_token"] = json!(secret);
                reply["approval_url"] = json!(format!("{origin}/v1/machine/enroll?flow_id={returned_flow}&open_token={secret}"));
            } else {
                reply["approval_url"] = link(&origin, method)["url"].clone();
            }
            reply
        }));
    if declined || reflected {
        return steps;
    }
    let same_account = !matches!(completion, Completion::OtherAccount);
    let finish_account = if same_account { ACCOUNT } else { OTHER_ACCOUNT };
    let recorded = recorded(
        ACCOUNT_RECORDING,
        &format!("publisher:personal:{vector}:complete"),
    );
    let wire = body(&recorded["request"]);
    let unsigned = json!({"flow_id": flow, "completion_code": CODE});
    let challenge_capture = Arc::clone(&capture);
    let challenge_wire = wire.clone();
    let finish_method = method;
    let flow_for_challenge = flow.clone();
    let sealed = Arc::new(Mutex::new(String::new()));
    let sealed_capture = Arc::clone(&sealed);
    steps.push(Step::new("POST", "/v1/machine/complete/challenge", Value::Null).reply_with(move |req| {
        assert_eq!(req.body(), &unsigned);
        assert!(req.bearer().is_none());
        let (payload, _) = challenge_wire["challenge"].as_str().unwrap().split_once('.').unwrap();
        let mut payload: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        payload["flow_id"] = json!(flow_for_challenge);
        payload["account"] = json!(finish_account);
        payload["key_fingerprint"] = json!(machine::fingerprint(&challenge_capture.lock().unwrap()).unwrap());
        payload["completion_code_hash"] = json!(machine::hash(&[3; 32]));
        payload["signed_in_as"] = match finish_method {
            "github" => json!({"method":finish_method,"email":null,"github_login":"Vector-Owner"}),
            "passkey" => json!({"method":finish_method,"email":null,"github_login":null}),
            _ => json!({"method":finish_method,"email":"vector@example.test","github_login":null}),
        };
        let challenge = seal(&payload);
        *sealed_capture.lock().unwrap() = challenge.clone();
        json!({"challenge": challenge, "expires_at_ms": 1800000300000u64})
    }));
    if !same_account {
        return steps;
    }
    let reply = match completion {
        Completion::Claim { recovery } => {
            json!({"attestation": CLAIM_TOKEN, "account_jwt": HUMAN_TOKEN,
            "followup_attestation": if recovery { RECOVERY_FOLLOWUP } else { FOLLOWUP }})
        }
        Completion::MissingFollowup => {
            json!({"attestation": CLAIM_TOKEN, "account_jwt": HUMAN_TOKEN})
        }
        _ => json!({"attestation": ATTESTATION}),
    };
    steps.push(Step::new("POST", recorded["request"]["path"].as_str().unwrap(), reply).expect(move |req| {
        let body = req.body();
        let challenge = &*sealed.lock().unwrap();
        assert!(req.bearer().is_none());
        let mut expected = wire.clone();
        expected["flow_id"] = json!(flow);
        expected["completion_code"] = json!(CODE);
        expected["challenge"] = json!(challenge);
        expected["sig_hex"] = body["sig_hex"].clone();
        assert_eq!(body, &expected);
        let public = &*capture.lock().unwrap();
        let transcript = format!("cortexkit-machine-complete|v1|account.cortexkit.io|{ACCOUNT}|{flow}|{}|{}|{challenge}",
            machine::fingerprint(public).unwrap(), machine::hash(&[3; 32]));
        let signature = Signature::from_slice(&machine::unhex(body["sig_hex"].as_str().unwrap(), 64).unwrap()).unwrap();
        let key = VerifyingKey::from_bytes(&machine::unhex(public, 32).unwrap().try_into().unwrap()).unwrap();
        key.verify_strict(transcript.as_bytes(), &signature).unwrap();
    }));
    steps
}

pub(super) fn direct(scope: &str, name: &str) -> Step {
    let reply = &recorded(CATALOG_RECORDING, name)["reply"];
    claim_start_request(scope, None, None)
        .status(201)
        .raw_reply(reply["body"].as_str().unwrap())
}

#[test]
fn publisher_name_wire_recordings_match_their_source_digests() {
    let sums = include_str!("../fixtures/publisher-name-v1/SHA256SUMS");
    let recordings = [
        (ACCOUNT_RECORDING, "account.json"),
        (CATALOG_RECORDING, "catalog.json"),
    ];
    let expected: String = recordings
        .iter()
        .map(|(data, file)| format!("{:x}  {file}\n", Sha256::digest(data.as_bytes())))
        .collect();
    assert_eq!(sums, expected);
}

struct RecordedSigner;

impl MachineSigner for RecordedSigner {
    fn public_key(&self) -> Result<String, machine::Error> {
        Ok(PUBLIC.into())
    }

    fn sign(&self, transcript: &[u8]) -> Result<MachineSignature, machine::Error> {
        Ok(MachineSignature {
            key_id: FINGERPRINT[..16].into(),
            public_key_hex: PUBLIC.into(),
            signature_hex: machine::hex(&support::key().sign(transcript).to_bytes()),
        })
    }
}

#[tokio::test]
async fn publisher_wire_decodes_each_account_reply_and_reproduces_completion_requests() {
    for case in recordings(ACCOUNT_RECORDING) {
        let name = case["name"].as_str().unwrap();
        let request = &case["request"];
        let reply = &case["reply"];
        let status = reply["status"].as_u64().unwrap();
        let raw_reply = reply["body"].as_str().unwrap();
        match (request["path"].as_str().unwrap(), status) {
            ("/v1/machine/step-up/start", 200) => {
                let start: Start = serde_json::from_str(raw_reply).unwrap();
                let client = cortexkit_account_cli::client::AccountClient::new(
                    "https://account.cortexkit.io",
                )
                .unwrap();
                let paste = body(request)["handoff_mode"] == "paste";
                assert_eq!(
                    machine::validate_start(&client, &start, paste)
                        .unwrap()
                        .as_str(),
                    start.approval_url.as_str(),
                    "{name}"
                );
            }
            ("/v1/machine/step-up/start", 400) => {
                let request_body = body(request);
                let standin = StandIn::new(vec![Step::new(
                    "POST",
                    request["path"].as_str().unwrap(),
                    Value::Null,
                )
                .status(400)
                .raw_reply(raw_reply)]);
                let result = standin
                    .client()
                    .machine_request::<Start>(
                        reqwest::Method::POST,
                        "/v1/machine/step-up/start",
                        Some(&request_body),
                        None,
                        None,
                    )
                    .await;
                assert!(
                    matches!(result, Err(ClientError::Api { code, .. }) if code == "invalid_request"),
                    "{name}"
                );
                standin.finish();
            }
            ("/v1/machine/complete", 200) => {
                let wire = body(request);
                let flow = wire["flow_id"].as_str().unwrap();
                let code = wire["completion_code"].as_str().unwrap();
                let challenge = wire["challenge"].as_str().unwrap();
                let unsigned = json!({"flow_id": flow, "completion_code": code});
                let exact_body = request["body"].as_str().unwrap().to_owned();
                let standin = StandIn::new(vec![
                    Step::new(
                        "POST",
                        "/v1/machine/complete/challenge",
                        json!({"challenge":challenge,"expires_at_ms":1800000300000u64}),
                    )
                    .expect(move |req| {
                        assert!(req.bearer().is_none());
                        assert_eq!(req.body(), &unsigned);
                    }),
                    Step::new("POST", "/v1/machine/complete", Value::Null)
                        .raw_reply(raw_reply)
                        .expect(move |req| {
                            assert!(req.bearer().is_none());
                            assert!(
                                req.raw_body == exact_body,
                                "signed request differs from the recording"
                            );
                        }),
                ]);
                let start_name = format!("{}:start", name.strip_suffix(":complete").unwrap());
                let start_case = recorded(ACCOUNT_RECORDING, &start_name);
                let start: Start =
                    serde_json::from_str(start_case["reply"]["body"].as_str().unwrap()).unwrap();
                let handback = HandBack::unproven(Zeroizing::new(code.into()));
                let complete = machine::complete_catalog_step_up(
                    &standin.client(),
                    &RecordedSigner,
                    PUBLIC,
                    &start,
                    &handback,
                    ACCOUNT,
                )
                .await
                .unwrap();
                let expected = body(reply);
                let actual = match complete {
                    CatalogCompletion::Key { attestation } => {
                        json!({"attestation": attestation.as_str()})
                    }
                    CatalogCompletion::Claim {
                        attestation,
                        account_jwt,
                    } => {
                        json!({"attestation": attestation.as_str(), "account_jwt": account_jwt.as_str()})
                    }
                    CatalogCompletion::ClaimWithKey {
                        attestation,
                        account_jwt,
                        followup_attestation,
                    } => json!({
                        "attestation": attestation.as_str(), "account_jwt": account_jwt.as_str(), "followup_attestation": followup_attestation.as_str()}),
                };
                assert!(actual == expected, "completion shape differs for {name}");
                standin.finish();
            }
            ("/v1/machine/enroll/confirm", 303) => {
                let url =
                    reqwest::Url::parse(reply["headers"]["location"].as_str().unwrap()).unwrap();
                assert_eq!(url.path(), "/machine-enroll/complete");
                assert!(url
                    .query_pairs()
                    .any(|(key, value)| key == "error" && value == "declined"));
                assert_eq!(raw_reply, "");
            }
            _ => panic!("unhandled recording {name}"),
        }
    }
}
