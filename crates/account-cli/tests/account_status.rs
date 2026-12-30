//! Account-status response decoder and command tests. The digest of the recorded
//! `GET /v1/machine/account` replies is pinned here and in test-vectors/machine-key/README.md.
#![cfg(any(unix, all(windows, feature = "test-seam")))]

mod support;

use cortexkit_account_cli::{
    client::ClientError,
    machine::{self, hex},
    status::{AccountSelf, KeyList, MethodKind, SignInMethod},
};
use reqwest::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};
use support::{
    platform,
    standin::{asking_for_links, StandIn, Step},
};

const ACCOUNT: &str = support::ACCOUNT;
const KEY_ID: &str = support::MACHINE_ID;
const WORKER_JWT: &str = "worker.account.jwt";
const LABEL: &str = "CortexKit workstation";
const CREATED_AT_MS: u64 = 1_791_028_800_000; // 3 Oct 2026 at 12:00 UTC.
const VECTORS: &str = include_str!("../../../test-vectors/machine-key/account-self.json");
const VECTORS_SHA256: &str = "210b445aae4c9422bd1e3e897a200537d1f62db578e11c815f94c8133adae8af";

struct StateHome {
    dir: tempfile::TempDir,
    vault: PathBuf,
}

impl StateHome {
    fn new(signed_in: bool) -> Self {
        let dir = platform::tempdir();
        let account = dir.path().join("cortexkit/account");
        fs::create_dir_all(&account).unwrap();
        let vault = fake_vault(dir.path());
        if signed_in {
            let mut machine = support::machine();
            machine.label = LABEL.into();
            machine.save(&account.join("machine.json")).unwrap();
        }
        Self { dir, vault }
    }

    fn run(&self, base: Option<&str>, args: &[&str]) -> Output {
        self.command(base, args).output().unwrap()
    }

    fn command(&self, base: Option<&str>, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        if let Some(base) = base {
            command.args(["--base-url", base]);
        }
        command
            .args(args)
            .env(platform::STATE_ENV, self.dir.path())
            .env("CK_AUTH_BIN", &self.vault)
            .env("CK_BIN", self.dir.path().join("absent-ck"))
            // Exact calendar assertions must not depend on the build host's time zone.
            .env("TZ", "UTC");
        command
    }
}

#[cfg(unix)]
fn fake_vault(root: &Path) -> PathBuf {
    let script = root.join("ck-auth");
    let content = format!(
        "#!/usr/bin/env python3\nimport subprocess, sys\nargs = sys.argv[1:]\n{}",
        support::signing_script()
    );
    fs::write(&script, content).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    script
}

#[cfg(windows)]
fn fake_vault(root: &Path) -> PathBuf {
    platform::native_vault(root, json!({"mode":"device", "seed":support::SEED}))
}

fn token_steps() -> Vec<Step> {
    vec![
        Step::new("POST", "/v1/machine/token/challenge", Value::Null)
            .expect(|request| {
                assert_eq!(
                    request.body(),
                    &json!({"key_id":KEY_ID,"aud":"cortexkit-account"})
                );
            })
            .reply_with(|request| {
                support::account_reply("/v1/machine/token/challenge", request.body())
            }),
        Step::new("POST", "/v1/machine/token", Value::Null)
            .expect(|request| {
                let body = request.body().as_object().unwrap();
                assert_eq!(body.len(), 4);
                assert_eq!(body["key_id"], KEY_ID);
                assert_eq!(body["aud"], "cortexkit-account");
            })
            .reply_with(|request| support::account_reply("/v1/machine/token", request.body())),
    ]
}

fn account_reply(methods: Value) -> Value {
    json!({
        "account_id": ACCOUNT,
        "created_at_ms": 1_700_000_000_000_u64,
        "methods": methods,
    })
}

fn keys_reply(last_used_at_ms: Option<u64>, revoked_at_ms: Option<u64>) -> Value {
    json!({"keys":[{
        "key_id": KEY_ID,
        "public_key": support::PUBLIC,
        "fingerprint": "21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9",
        "label": LABEL,
        "created_at_ms": CREATED_AT_MS,
        "last_used_at_ms": last_used_at_ms,
        "revoked_at_ms": revoked_at_ms,
    }]})
}

fn live_steps(
    methods: Value,
    last_used_at_ms: Option<u64>,
    revoked_at_ms: Option<u64>,
) -> Vec<Step> {
    let mut steps = token_steps();
    steps.extend([
        Step::new("GET", "/v1/machine/account", account_reply(methods)).expect(|request| {
            assert_eq!(request.bearer(), Some(WORKER_JWT));
            assert!(request.raw_body.is_empty());
        }),
        Step::new(
            "GET",
            "/v1/machine/keys",
            keys_reply(last_used_at_ms, revoked_at_ms),
        )
        .expect(|request| {
            assert_eq!(request.bearer(), Some(WORKER_JWT));
            assert!(request.raw_body.is_empty());
        }),
    ]);
    if revoked_at_ms.is_none() {
        steps.push(
            Step::new("GET", "/v1/machine/deletion", json!({"deletion":null})).expect(|request| {
                assert_eq!(request.bearer(), Some(WORKER_JWT));
                assert!(request.raw_body.is_empty());
            }),
        );
    }
    steps
}

fn local_bus(
    home: &StateHome,
) -> (
    std::net::TcpListener,
    subc_transport::connection_file::ConnectionInfo,
    PathBuf,
) {
    use subc_transport::connection_file::{self, ConnectionInfo, Endpoint, SCHEMA_VERSION};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let info = ConnectionInfo {
        schema: SCHEMA_VERSION,
        wire_version: Some(subc_protocol::PROTOCOL_VERSION),
        endpoints: vec![Endpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        }],
        key: vec![7; 32],
        daemon_id: [8; 16],
        pid: std::process::id(),
        daemon_ver: "test".into(),
    };
    let path = home.dir.path().join("local.connection");
    connection_file::write_atomic(&path, &info).unwrap();
    (listener, info, path)
}

#[test]
fn terminal_status_makes_one_read_only_connected_devices_account_check() {
    use std::{thread, time::Duration};
    use subc_protocol::{frame::Frame, Flags, FrameType, Priority};
    use subc_transport::{authenticate_server, read_frame, write_frame};

    let other = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let error = |code| json!({"code":code,"message":"synthetic local response"});
    let signed_out = "Connected Devices is signed out on this computer. Run `ck account login --pair` to connect it to your other devices.";
    let still_waiting = "Connected Devices hasn't finished signing in on this computer. Run `ck account login --pair` to see where it stands.";
    let saved = |account| {
        json!({
            "account": account,
            "enrollment_id": support::standin::ENROLLMENT_ID,
            "code": "4862-0469-1599",
            "activate_after_ms": "1800000000000",
        })
        .to_string()
    };
    for (kind, reply, expected, saved_request) in [
        (
            FrameType::Error,
            error("not_enrolled"),
            Some(still_waiting),
            Some(saved(ACCOUNT)),
        ),
        (
            FrameType::Error,
            error("not_enrolled"),
            Some(signed_out),
            Some(saved(other)),
        ),
        (
            FrameType::Error,
            error("not_enrolled"),
            Some(signed_out),
            Some("unreadable request".into()),
        ),
        (
            FrameType::Error,
            error("not_enrolled"),
            Some(signed_out),
            None,
        ),
        (
            FrameType::Response,
            json!({"account_id":other}),
            Some("Connected Devices uses a different account on this computer."),
            None,
        ),
        (
            FrameType::Response,
            json!({"account_id":ACCOUNT}),
            None,
            None,
        ),
        (
            FrameType::Error,
            json!({"code":"account_deleted","message":"synthetic local response","detail":{"account_id":other}}),
            Some("Connected Devices still belongs to a deleted account on this computer."),
            None,
        ),
        (
            FrameType::Error,
            error("credential_invalid"),
            Some("Connected Devices can't read its sign-in on this computer."),
            None,
        ),
        (FrameType::Error, error("fed_not_ready"), None, None),
        (FrameType::Error, error("account_deleted"), None, None),
        (
            FrameType::Response,
            json!({"account_id":"not-an-account"}),
            None,
            None,
        ),
    ] {
        let home = StateHome::new(true);
        let saved_path = home
            .dir
            .path()
            .join("cortexkit/account/connected-devices-request.json");
        let saved_before = saved_request.map(|saved| {
            cortexkit_account_cli::secret_file::write_secret_atomic(&saved_path, saved.as_bytes())
                .unwrap();
            fs::read(&saved_path).unwrap()
        });
        let remote = StandIn::new(asking_for_links(live_steps(json!([]), None, None), false));
        let (listener, info, path) = local_bus(&home);
        let bus = thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
                tokio::time::timeout(Duration::from_secs(10), async {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let (mut stream, _) = listener.accept().await.unwrap();
                    authenticate_server(&mut stream, &info.key, &info.daemon_id, &info.daemon_ver, Duration::from_secs(3)).await.unwrap();
                    for (channel, epoch, kind, body) in [
                        (0, 0, FrameType::Response, json!({"op":"route.open","route_channel":7,"route_epoch":11})),
                        (7, 11, kind, reply),
                    ] {
                        let request = read_frame(&mut stream).await.unwrap().unwrap();
                        assert_eq!((request.header.channel, request.header.epoch), (channel, epoch));
                        let request_body: Value = serde_json::from_slice(&request.body).unwrap();
                        if channel == 0 {
                            assert!(matches!(serde_json::from_value::<subc_control::ClientControlRequest>(request_body),
                                Ok(subc_control::ClientControlRequest::RouteOpen {
                                    target: subc_protocol::RouteTarget::ManagementSurface {module_id},
                                    consumer_identity: None, ..
                                }) if module_id == "callosum"));
                        } else {
                            assert!(request_body == json!({"method":"callosum.account_read","params":{}}));
                        }
                        let frame = Frame::build(kind, Flags::new(false, Priority::Interactive, true), channel, epoch, request.header.corr, body.to_string().into_bytes()).unwrap();
                        write_frame(&mut stream, &frame).await.unwrap();
                    }
                    assert!(read_frame(&mut stream).await.unwrap().is_none(), "sent more than one local read");
                }).await.expect("status did not finish its local read");
            });
        });
        let mut command = home.command(Some(&remote.base), &["status"]);
        #[cfg(unix)]
        let unexpected_call = {
            let helper = home.dir.path().join("ck");
            let marker = home.dir.path().join("ck-called");
            fs::write(&helper, "#!/bin/sh\n: > \"$CK_CALL_MARKER\"\nexit 1\n").unwrap();
            fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
            command.env("CK_BIN", helper).env("CK_CALL_MARKER", &marker);
            marker
        };
        let out = command
            .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
            .env("SUBC_CONNECTION_FILE", path)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains(other));
        assert!(!text.contains("synthetic local response"));
        assert!(
            text.lines()
                .find(|line| line.starts_with("Connected Devices"))
                == expected,
            "wrong Connected Devices status for this reply"
        );
        assert!(out.stderr.is_empty());
        bus.join().unwrap();
        remote.finish();
        #[cfg(unix)]
        assert!(
            !unexpected_call.exists(),
            "status called a Connected Devices helper"
        );
        match saved_before {
            Some(saved) => assert!(
                fs::read(&saved_path).unwrap() == saved,
                "status rewrote the saved request"
            ),
            None => assert!(!saved_path.exists(), "status created a saved request"),
        }
    }
}

#[test]
fn status_waiting_for_approval_omits_connected_devices_account_check() {
    use cortexkit_account_cli::enrollment_state::{self, Pending};
    use support::standin::{fingerprint, machine_enrollment, ENROLLMENT_ID};

    let home = StateHome::new(false);
    let state_dir = home.dir.path().join("cortexkit/account");
    let mut machine = support::machine();
    machine.key_id = None;
    machine.save(&state_dir.join("machine.json")).unwrap();
    let mut view = machine_enrollment(ENROLLMENT_ID, &machine.public_key_hex, "pending");
    view["account"] = json!(ACCOUNT);
    let remote = StandIn::new(vec![Step::new(
        "GET",
        format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
        json!({"enrollment":view,"retry_after_s":60}),
    )]);
    let pending = Pending {
        service_origin: Some(remote.base.clone()),
        loaded: None,
        write_id: None,
        account: ACCOUNT.into(),
        device_id: ENROLLMENT_ID.into(),
        target_machine_key_id: None,
        ed25519_pubkey_hex: machine.public_key_hex.clone(),
        approval_fingerprint: fingerprint(&machine.public_key_hex),
        enrollment_token: zeroize::Zeroizing::new("synthetic enrollment token".into()),
        token_expires_at_ms: None,
        pair: None,
    };
    enrollment_state::save(&state_dir.join("enrollment.json"), &pending).unwrap();
    let (listener, _, path) = local_bus(&home);
    let out = home
        .command(Some(&remote.base), &["status"])
        .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
        .env("SUBC_CONNECTION_FILE", path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let shown = String::from_utf8_lossy(&out.stdout);
    assert!(shown.contains("This computer waits for approval on another device of yours."));
    assert!(!shown.contains("Connected Devices"));
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "an enrollment report should not ask for the local Connected Devices account"
    );
    remote.finish();
}

#[test]
fn json_and_redirected_status_do_not_ask_connected_devices() {
    for (args, assume_tty) in [(&["status"][..], false), (&["status", "--json"][..], true)] {
        let home = StateHome::new(false);
        let (listener, _, path) = local_bus(&home);
        let mut command = home.command(None, args);
        command
            .env("SUBC_CONNECTION_FILE", path)
            .env_remove("CK_ACCOUNT_TEST_ASSUME_TTY");
        if assume_tty {
            command.env("CK_ACCOUNT_TEST_ASSUME_TTY", "1");
        }
        assert!(command.output().unwrap().status.success());
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }
}

fn vector_observation(name: &str) -> Value {
    serde_json::from_str::<Value>(VECTORS).unwrap()["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|observation| observation["name"] == name)
        .unwrap_or_else(|| panic!("missing vector {name}"))
        .clone()
}

fn assert_no_secrets(output: &Output) {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!text.contains(WORKER_JWT), "{text}");
    assert!(!text.contains(support::PUBLIC), "{text}");
    assert!(!text.contains(support::SEED), "{text}");
}

#[test]
fn account_self_vectors_are_pinned_and_decode_byte_for_byte() {
    assert_eq!(hex(&Sha256::digest(VECTORS.as_bytes())), VECTORS_SHA256);
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(vectors["format"], "machine-key-account-self-v1");
    assert_eq!(vectors["clock_ms"], 1_800_000_000_000_u64);
    let names = vectors["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|observation| observation["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        [
            "account-self:linked-methods",
            "account-self:email-only",
            "account-self:github-no-email",
            "account-self:expired-bearer",
            "keys:expired-bearer",
            "worker:revoked-key-challenge",
        ]
    );

    for name in [
        "account-self:linked-methods",
        "account-self:email-only",
        "account-self:github-no-email",
    ] {
        let observation = vector_observation(name);
        assert_eq!(observation["request"]["method"], "GET");
        assert_eq!(observation["request"]["path"], "/v1/machine/account");
        assert_eq!(observation["reply"]["status"], 200);
        let raw = observation["reply"]["body"].as_str().unwrap();
        let decoded: AccountSelf = serde_json::from_str(raw).unwrap();
        assert_eq!(serde_json::to_string(&decoded).unwrap(), raw, "{name}");
    }

    let linked: AccountSelf = serde_json::from_str(
        vector_observation("account-self:linked-methods")["reply"]["body"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(linked.account_id, "01MCC5RM00VP4QK7KGSSH23Q0K");
    assert_eq!(linked.created_at_ms, 1_799_996_000_000);
    assert_eq!(
        linked.methods,
        vec![
            SignInMethod {
                kind: MethodKind::Github,
                label: "Account.Vector@example.com".into(),
            },
            SignInMethod {
                kind: MethodKind::Apple,
                label: "account-vector@privaterelay.appleid.com".into(),
            },
            SignInMethod {
                kind: MethodKind::Passkey,
                label: "2 passkeys".into(),
            },
        ]
    );
}

#[tokio::test]
async fn account_self_and_keys_expired_bearer_refusals_match_vectors() {
    for name in ["account-self:expired-bearer", "keys:expired-bearer"] {
        let observation = vector_observation(name);
        assert_eq!(observation["reply"]["status"], 401);
        assert_eq!(observation["reply"]["body"], r#"{"error":"auth_failed"}"#);
        let path = observation["request"]["path"].as_str().unwrap();
        let bearer = observation["request"]["headers"]["Authorization"]
            .as_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap()
            .to_owned();
        let expected_bearer = bearer.clone();
        let reply: Value =
            serde_json::from_str(observation["reply"]["body"].as_str().unwrap()).unwrap();
        let server = StandIn::new(vec![Step::new("GET", path, reply).status(401).expect(
            move |request| {
                assert_eq!(request.bearer(), Some(expected_bearer.as_str()));
                assert!(request.raw_body.is_empty());
            },
        )]);
        let result = match path {
            "/v1/machine/account" => server
                .client()
                .machine_request::<AccountSelf>(Method::GET, path, None, Some(&bearer), None)
                .await
                .map(|_| ()),
            "/v1/machine/keys" => server
                .client()
                .machine_request::<KeyList>(Method::GET, path, None, Some(&bearer), None)
                .await
                .map(|_| ()),
            other => panic!("unexpected vector path {other}"),
        };
        assert!(matches!(
            result,
            Err(ClientError::Api { status, code, .. })
                if status == reqwest::StatusCode::UNAUTHORIZED && code == "auth_failed"
        ));
        server.finish();
    }
}

#[tokio::test]
async fn revoked_worker_challenge_vector_decodes_as_machine_revoked() {
    let observation = vector_observation("worker:revoked-key-challenge");
    assert_eq!(observation["reply"]["status"], 401);
    assert_eq!(
        observation["reply"]["body"],
        r#"{"error":"machine_revoked"}"#
    );
    let body: Value =
        serde_json::from_str(observation["request"]["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        body,
        json!({"key_id":"01MCC5RM00VP4QK7KGSSH23Q0M","aud":"cortexkit-account"})
    );
    let expected_body = body.clone();
    let reply: Value =
        serde_json::from_str(observation["reply"]["body"].as_str().unwrap()).unwrap();
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/token/challenge",
        reply,
    )
    .status(401)
    .expect(move |request| {
        assert_eq!(request.body(), &expected_body);
        assert!(request.bearer().is_none());
    })]);
    let error = server
        .client()
        .machine_request::<Value>(
            Method::POST,
            "/v1/machine/token/challenge",
            Some(&body),
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ClientError::Api { status, code, .. }
            if status == reqwest::StatusCode::UNAUTHORIZED && code == "machine_revoked"
    ));
    server.finish();
}

#[test]
fn status_signed_in_with_multiple_methods_human_and_json() {
    for json_output in [false, true] {
        let home = StateHome::new(true);
        let last_used_at_ms = machine::now_ms();
        let methods = json!([
            {"kind":"github","label":"person@example.com"},
            {"kind":"apple","label":"vector-status@privaterelay.appleid.com"},
            {"kind":"passkey","label":"2 passkeys"}
        ]);
        let server = StandIn::new(asking_for_links(
            live_steps(methods.clone(), Some(last_used_at_ms), None),
            json_output,
        ));
        let args = if json_output {
            vec!["status", "--json"]
        } else {
            vec!["status"]
        };
        let output = home.run(Some(&server.base), &args);
        server.finish();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_no_secrets(&output);
        if json_output {
            let value: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                value,
                json!({
                    "signed_in": true,
                    "account_id": ACCOUNT,
                    "methods": methods,
                    "computer": {
                        "label": LABEL,
                        "key_id": KEY_ID,
                        "created_at_ms": CREATED_AT_MS,
                        "last_used_at_ms": last_used_at_ms,
                        "revoked": false,
                    },
                    "deletion": null,
                    "reachable": true,
                    "error": null,
                })
            );
        } else {
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!(
                    "Signed in to CortexKit account {ACCOUNT}\n  Sign-in methods:\n    GitHub  person@example.com\n    Apple   vector-status@privaterelay.appleid.com\n    2 passkeys\n  This computer: \"{LABEL}\", added 3 Oct 2026, last used today\n"
                )
            );
        }
    }
}

#[test]
fn status_accepts_new_members_and_prints_safe_future_method_names() {
    let methods = json!([
        {"kind":"passkey", "label":"Passkey", "extra": true},
        {"kind":"later_method", "label":"Future sign-in"},
        {"kind":"unsafe\nkind", "label":"Another sign-in"}
    ]);
    for args in [&["status"][..], &["status", "--json"][..]] {
        let home = StateHome::new(true);
        let mut steps = live_steps(methods.clone(), None, None);
        steps[2].reply["extra"] = json!(true);
        steps[3].reply["extra"] = json!(true);
        steps[3].reply["keys"][0]["extra"] = json!(true);
        let server = StandIn::new(asking_for_links(steps, args.contains(&"--json")));
        let output = home.run(Some(&server.base), args);
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(!text.contains("unsafe"), "{text}");
        if args.contains(&"--json") {
            let value: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(value["reachable"], true);
            assert_eq!(value["account_id"], ACCOUNT);
            assert_eq!(value["computer"]["key_id"], KEY_ID);
            assert_eq!(
                value["methods"],
                json!([
                    {"kind":"passkey", "label":"Passkey"},
                    {"kind":"later_method", "label":"Future sign-in"},
                    {"kind":"unknown", "label":"Another sign-in"},
                ])
            );
        } else {
            assert!(text.contains("later_method  Future sign-in"), "{text}");
        }
        server.finish();
    }
}

#[test]
fn status_generic_labels_and_yesterday_human_and_json() {
    for json_output in [false, true] {
        let home = StateHome::new(true);
        let last_used_at_ms = machine::now_ms() - 86_400_000;
        let methods = json!([
            {"kind":"github","label":"GitHub account"},
            {"kind":"passkey","label":"Passkey"}
        ]);
        let server = StandIn::new(asking_for_links(
            live_steps(methods.clone(), Some(last_used_at_ms), None),
            json_output,
        ));
        let args = if json_output {
            vec!["status", "--json"]
        } else {
            vec!["status"]
        };
        let output = home.run(Some(&server.base), &args);
        server.finish();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        if json_output {
            let value: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(value["methods"], methods);
            assert_eq!(value["computer"]["last_used_at_ms"], last_used_at_ms);
            assert_eq!(value["reachable"], true);
            assert_eq!(value["error"], Value::Null);
        } else {
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(
                text.contains("  Sign-in methods:\n    GitHub account\n    Passkey\n"),
                "{text}"
            );
            assert!(text.contains(", last used yesterday\n"), "{text}");
            assert!(!text.contains("GitHub (GitHub account)"), "{text}");
            assert!(!text.contains("Passkey (Passkey)"), "{text}");
        }
    }
}

#[test]
fn status_not_signed_in_human_and_json_exit_zero() {
    let home = StateHome::new(false);
    let human = home.run(None, &["status"]);
    assert_eq!(human.status.code(), Some(0), "{human:?}");
    assert!(human.stderr.is_empty(), "{human:?}");
    assert_eq!(
        String::from_utf8(human.stdout).unwrap(),
        "Not signed in. Run `ck account login`.\nTo connect this computer to your other devices with one sign-in, run `ck account login --pair`.\n"
    );

    let json_output = home.run(None, &["status", "--json"]);
    assert_eq!(json_output.status.code(), Some(0), "{json_output:?}");
    assert!(json_output.stderr.is_empty(), "{json_output:?}");
    let value: Value = serde_json::from_slice(&json_output.stdout).unwrap();
    assert_eq!(
        value,
        json!({
            "signed_in": false,
            "account_id": null,
            "methods": null,
            "computer": null,
            "deletion": null,
            "reachable": false,
            "error": null,
        })
    );
}

#[cfg(unix)]
#[test]
fn login_and_status_distinguish_a_password_locked_vault_without_a_key_lookup() {
    let locked = "The Credential Vault is locked. Enter its password with `ck auth unlock`.";
    let generic = "Check that it is running: ck auth status";
    let key_gone = "This computer's account key isn't in the Credential Vault any more";
    for (saved, args, behavior, expected, calls) in [
        (
            false,
            &["login", "--method", "github"][..],
            "locked",
            locked,
            "list\n",
        ),
        (
            true,
            &["login", "--method", "github"][..],
            "locked",
            locked,
            "sign\n",
        ),
        (true, &["status"][..], "locked", locked, "sign\n"),
        (true, &["status", "--json"][..], "locked", locked, "sign\n"),
        (true, &["status"][..], "stopped", generic, "sign\nlist\n"),
        (true, &["status"][..], "suffix", generic, "sign\nlist\n"),
        (true, &["status"][..], "stdout", generic, "sign\nlist\n"),
        (true, &["status"][..], "wrong_code", generic, "sign\nlist\n"),
        (true, &["status"][..], "absent", key_gone, "sign\nlist\n"),
    ] {
        let home = StateHome::new(saved);
        let log = home.dir.path().join("vault-calls");
        let server = StandIn::new(if saved && args[0] == "login" {
            vec![token_steps().remove(0)]
        } else {
            Vec::new()
        });
        fs::write(&home.vault, r#"#!/usr/bin/env python3
import os, sys
mode = os.environ['VAULT_FIXTURE']
verb = sys.argv[1]
with open(os.environ['VAULT_CALLS'], 'a') as log:
    print(verb, file=log)
if verb == 'sign':
    sys.stdin.buffer.read()
elif mode != 'locked':
    credentials = '[]' if mode == 'absent' else '[{"id":"signing:ck-account-machine:1","state":"active"}]'
    print('{"v":1,"credentials":' + credentials + '}')
    sys.exit(0)
if mode in ('locked', 'suffix', 'stdout', 'wrong_code'):
    print("error: Locked. Enter the vault's password with `ck auth unlock`.", file=sys.stderr)
if mode == 'stdout':
    print('synthetic-helper-output')
if mode == 'suffix':
    print('synthetic-helper-output', file=sys.stderr)
if mode in ('stopped', 'absent'):
    print('synthetic-helper-output', file=sys.stderr)
sys.exit(3 if mode == 'wrong_code' else 4)
"#).unwrap();
        let out = home
            .command(Some(&server.base), args)
            .env("VAULT_CALLS", &log)
            .env("VAULT_FIXTURE", behavior)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "{} / {saved} / {behavior}",
            args[0]
        );
        if args.contains(&"--json") {
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert!(report["error"]["code"] == "vault_error");
            assert!(report["error"]["message"] == expected);
            assert!(out.stderr.is_empty());
        } else {
            let shown = String::from_utf8_lossy(&out.stderr);
            assert!(
                shown.contains(expected),
                "{} / {saved} / {behavior}: wrong vault advice",
                args[0]
            );
            assert!(!shown.contains("synthetic-helper-output"));
            assert!(!shown.contains("error: Locked"));
        }
        assert_eq!(fs::read_to_string(log).unwrap(), calls);
        server.finish();
    }
}

#[test]
fn closed_status_stdout_is_quiet_for_text_but_fails_for_json() {
    let home = StateHome::new(false);
    for args in [&[][..], &["status"], &["status", "--json"]] {
        let output = home
            .command(None, args)
            .stdout(platform::closed_stdout())
            .output()
            .unwrap();
        if args.ends_with(&["--json"]) {
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .starts_with("ck account: The output could not be written: "),
                "{output:?}"
            );
        } else {
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
        }
    }
}

#[cfg(feature = "test-seam")]
#[test]
fn closing_stdout_preserves_the_account_deleted_exit_code() {
    let home = StateHome::new(true);
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/token/challenge",
        Value::Null,
    )
    .refusal(403, "account_deleted")]);
    let output = home
        .command(Some(&server.base), &["status"])
        .stdout(platform::closed_stdout())
        .output()
        .unwrap();
    server.finish();
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn status_revoked_and_unknown_key_refusals_human_and_json() {
    for code in ["machine_revoked", "machine_not_found"] {
        for json_output in [false, true] {
            let home = StateHome::new(true);
            let server = StandIn::new(vec![Step::new(
                "POST",
                "/v1/machine/token/challenge",
                Value::Null,
            )
            .refusal(401, code)
            .expect(|request| {
                assert_eq!(
                    request.body(),
                    &json!({"key_id":KEY_ID,"aud":"cortexkit-account"})
                );
            })]);
            let args = if json_output {
                vec!["status", "--json"]
            } else {
                vec!["status"]
            };
            let output = home.run(Some(&server.base), &args);
            server.finish();
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(output.stderr.is_empty(), "{output:?}");
            assert_no_secrets(&output);
            let message = format!(
                "This computer's account key was removed from account {ACCOUNT}. Run `ck account login` to add it again."
            );
            if json_output {
                let value: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(
                    value,
                    json!({
                        "signed_in": true,
                        "account_id": ACCOUNT,
                        "methods": null,
                        "computer": {
                            "label": LABEL,
                            "key_id": KEY_ID,
                            "created_at_ms": null,
                            "last_used_at_ms": null,
                            "revoked": code == "machine_revoked",
                        },
                        "deletion": null,
                        "reachable": true,
                        "error": {"code":code,"message":message},
                    })
                );
            } else {
                assert!(
                    String::from_utf8(output.stdout).unwrap() ==
                    format!("{message}\nTo connect this computer to your other devices with one sign-in, run `ck account login --pair`.\n"),
                    "the removed computer needs both its status and the pair guidance"
                );
            }
        }
    }
}

#[test]
fn status_listed_revoked_key_keeps_live_computer_details_in_json() {
    let home = StateHome::new(true);
    let last_used_at_ms = machine::now_ms();
    let server = StandIn::new(live_steps(
        json!([{"kind":"email","label":"person@example.com"}]),
        Some(last_used_at_ms),
        Some(last_used_at_ms),
    ));
    let output = home.run(Some(&server.base), &["status", "--json"]);
    server.finish();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["reachable"], true);
    assert_eq!(value["methods"], Value::Null);
    assert_eq!(value["error"]["code"], "machine_revoked");
    assert_eq!(
        value["computer"],
        json!({
            "label": LABEL,
            "key_id": KEY_ID,
            "created_at_ms": CREATED_AT_MS,
            "last_used_at_ms": last_used_at_ms,
            "revoked": true,
        })
    );
}

#[test]
fn status_unreachable_prints_local_part_and_json_error() {
    for json_output in [false, true] {
        let home = StateHome::new(true);
        let server = StandIn::new(vec![Step::new(
            "POST",
            "/v1/machine/token/challenge",
            Value::Null,
        )
        .disconnect()]);
        let args = if json_output {
            vec!["status", "--json"]
        } else {
            vec!["status"]
        };
        let output = home.run(Some(&server.base), &args);
        server.finish();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_no_secrets(&output);
        if json_output {
            let value: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                value,
                json!({
                    "signed_in": true,
                    "account_id": ACCOUNT,
                    "methods": null,
                    "computer": {
                        "label": LABEL,
                        "key_id": KEY_ID,
                        "created_at_ms": null,
                        "last_used_at_ms": null,
                        "revoked": false,
                    },
                    "deletion": null,
                    "reachable": false,
                    "error": {"code":"unreachable","message":"connection failed"},
                })
            );
        } else {
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!(
                    "Signed in to CortexKit account {ACCOUNT} as \"{LABEL}\" (couldn't reach the account service: connection failed)\n"
                )
            );
        }
    }
}

/// The service was reached, so a person who reads this must not look for a network problem.
#[test]
fn status_tells_a_refusal_from_a_lost_connection() {
    for (status, code, reason) in [
        (
            503,
            "approval_unavailable",
            "Approval is temporarily unavailable.",
        ),
        (403, "account_not_active", "The account is inactive."),
        (
            409,
            "account_deletion_pending",
            "This account is being deleted. To cancel the deletion, run `ck account delete --cancel`",
        ),
        // Only with the documented status this code says that the key was removed.
        (
            500,
            "machine_not_found",
            "The computer was not found. (HTTP 500)",
        ),
    ] {
        let home = StateHome::new(true);
        let step =
            || Step::new("POST", "/v1/machine/token/challenge", Value::Null).refusal(status, code);
        let server = StandIn::new(vec![step(), step()]);
        let human = home.run(Some(&server.base), &["status"]);
        assert_eq!(human.status.code(), Some(1), "{human:?}");
        let text = String::from_utf8_lossy(&human.stdout);
        assert!(
            text.contains(&format!(
                "(the account service answered with an error: {reason}"
            )),
            "{text}"
        );
        assert!(!text.contains("couldn't reach"), "{text}");
        let program = home.run(Some(&server.base), &["status", "--json"]);
        let report: Value = serde_json::from_slice(&program.stdout).unwrap();
        assert_eq!(report["reachable"], true);
        assert_eq!(report["error"]["code"], code);
        server.finish();
    }
}

#[test]
fn status_that_cannot_read_this_computer_is_an_error_and_with_json_one_object() {
    for (broken, code) in [("vault", "vault_error"), ("file", "state_error")] {
        let mut home = StateHome::new(true);
        if broken == "vault" {
            home.vault = home.dir.path().join("no-such-vault");
        } else {
            let file = home.dir.path().join("cortexkit/account/machine.json");
            fs::write(file, "{").unwrap();
        }
        let human = home.run(None, &["status"]);
        assert_eq!(human.status.code(), Some(1), "{human:?}");
        assert!(human.stdout.is_empty() && !human.stderr.is_empty());

        let output = home.run(None, &["status", "--json"]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["signed_in"], broken == "vault");
        assert_eq!(value["reachable"], false);
        assert_eq!(value["error"]["code"], code);
        let message = value["error"]["message"].as_str().unwrap();
        assert!(String::from_utf8_lossy(&human.stderr).contains(message));
    }
}

#[test]
fn bare_account_is_status_plus_one_help_line() {
    let home = StateHome::new(true);
    let methods = json!([{"kind":"email","label":"person@example.com"}]);
    let status_server = StandIn::new(asking_for_links(
        live_steps(methods.clone(), Some(1_800_000_000_000), None),
        false,
    ));
    let status = home.run(Some(&status_server.base), &["status"]);
    status_server.finish();
    assert_eq!(status.status.code(), Some(0), "{status:?}");
    let status_text = String::from_utf8(status.stdout).unwrap();

    let bare_server = StandIn::new(asking_for_links(
        live_steps(methods, Some(1_800_000_000_000), None),
        false,
    ));
    let bare = home.run(Some(&bare_server.base), &[]);
    bare_server.finish();
    assert_eq!(bare.status.code(), Some(0), "{bare:?}");
    assert!(bare.stderr.is_empty(), "{bare:?}");
    assert_eq!(
        String::from_utf8(bare.stdout).unwrap(),
        format!("{status_text}Run `ck account --help` for other commands.\n")
    );
}

#[test]
fn status_keeps_live_account_when_deletion_route_is_missing() {
    let home = StateHome::new(true);
    let last_used = machine::now_ms();
    let methods = json!([{"kind":"email","label":"person@example.invalid"}]);
    for args in [&["status"][..], &["status", "--json"][..], &[][..]] {
        let mut steps = live_steps(methods.clone(), Some(last_used), None);
        let deletion = steps.pop().unwrap().refusal(404, "not_found");
        steps.push(deletion);
        let server = StandIn::new(asking_for_links(steps, args.contains(&"--json")));
        let output = home.run(Some(&server.base), args);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_no_secrets(&output);
        if args.contains(&"--json") {
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["signed_in"], true);
            assert_eq!(report["reachable"], true);
            assert_eq!(report["deletion"], Value::Null);
            assert_eq!(
                report["error"],
                json!({"code":"deletion_status_unavailable", "message":"Deletion status: unavailable"})
            );
            assert_eq!(report["account_id"], ACCOUNT);
            assert_eq!(report["methods"], methods);
            assert_eq!(report["computer"]["label"], LABEL);
            assert_eq!(report["computer"]["last_used_at_ms"], last_used);
        } else {
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(
                text.contains(&format!("Signed in to CortexKit account {ACCOUNT}")),
                "{text}"
            );
            assert!(text.contains("person@example.invalid"), "{text}");
            assert!(
                text.contains(&format!("This computer: \"{LABEL}\"")),
                "{text}"
            );
            assert_eq!(
                text.lines()
                    .filter(|line| *line == "Deletion status: unavailable")
                    .count(),
                1,
                "{text}"
            );
            assert!(
                !text.contains("couldn't reach the account service"),
                "{text}"
            );
            if args.is_empty() {
                assert!(
                    text.ends_with("Run `ck account --help` for other commands.\n"),
                    "{text}"
                );
            }
        }
        server.finish();
    }
}

#[test]
fn status_keeps_live_details_after_an_unreadable_or_lost_deletion_reply() {
    let home = StateHome::new(true);
    let methods = json!([{"kind":"email","label":"person@example.invalid"}]);
    for deletion in [
        Step::new("GET", "/v1/machine/deletion", json!({"deletion":42})),
        Step::new("GET", "/v1/machine/deletion", Value::Null).disconnect(),
    ] {
        let mut steps = live_steps(methods.clone(), None, None);
        steps.pop();
        steps.push(deletion);
        let server = StandIn::new(steps);
        let output = home.run(Some(&server.base), &["status", "--json"]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["reachable"], true);
        assert_eq!(report["methods"], methods);
        assert_eq!(report["deletion"], Value::Null);
        assert_eq!(report["error"]["code"], "deletion_status_unavailable");
        server.finish();
    }
}

#[test]
fn status_help_documents_the_json_object() {
    let home = StateHome::new(false);
    let output = home.run(None, &["status", "--help"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("Usage: ck account status"), "{help}");
    for field in [
        "signed_in",
        "account_id",
        "methods",
        "computer",
        "created_at_ms",
        "last_used_at_ms",
        "revoked",
        "deletion",
        "reachable",
        "error",
    ] {
        assert!(help.contains(field), "missing {field}: {help}");
    }
    assert!(help.contains("--json"), "{help}");
}
