//! Device approval through `ck account`: every new route against a strict stand-in
//! built from section 14's shapes, the signed bodies checked against the frozen
//! transcript families, and the pending login path with its approve, cancel and wait
//! outcomes.
// The native Windows vault fixture is built only with the opt-in test seam.
#![cfg(any(unix, all(windows, feature = "test-seam")))]

#[cfg(all(unix, feature = "test-seam"))]
#[path = "device_approval/interrupt.rs"]
mod interrupt;
#[cfg(feature = "test-seam")]
#[path = "device_approval/leave.rs"]
mod leave;
#[path = "device_approval/list.rs"]
mod list;
#[cfg(feature = "test-seam")]
#[path = "device_approval/list_json.rs"]
mod list_json;
#[cfg(all(unix, feature = "test-seam"))]
#[path = "device_approval/local_approval.rs"]
mod local_approval;
#[cfg(all(unix, feature = "test-seam"))]
#[path = "device_approval/removal_cli.rs"]
mod removal_cli;
#[path = "device_approval/removal_metadata.rs"]
mod removal_metadata;
#[cfg(feature = "test-seam")]
#[path = "device_approval/signed_removal.rs"]
mod signed_removal;
#[cfg(feature = "test-seam")]
#[path = "device_approval/status_joining.rs"]
mod status_joining;
mod support;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_account_cli::machine::hex;
use serde_json::{json, Value};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    cell::Cell,
    ffi::OsString,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
};
use support::platform;
use support::standin::*;

use cortexkit_account_cli::{
    approval::{DeleteReply, KeyResult},
    devices::{
        confirm_code, next_poll_seconds, pending_notice, Devices, DevicesError, Terminal,
        ERROR_POLL_SECONDS, LOGIN_POLL_SECONDS,
    },
    machine::{self, Machine},
    machine_signer::{MachineSigner, Signature},
};

/// Signs with the test machine key in process.
struct TestSigner;

impl MachineSigner for TestSigner {
    fn public_key(&self) -> Result<String, machine::Error> {
        Ok(public_key(SEED))
    }
    fn sign(&self, payload: &[u8]) -> Result<Signature, machine::Error> {
        Ok(Signature {
            key_id: "21fe31dfa154a261".into(),
            public_key_hex: public_key(SEED),
            signature_hex: hex(&ed25519_dalek::Signer::sign(&signing_key(), payload).to_bytes()),
        })
    }
}

/// The time on the clock of every test here. The recorded times belong to this day, so no test
/// compares them with the real clock.
const NOW: u64 = 1_800_000_000_000;
/// When a challenge for the key of a waiting computer ends: later than any test here waits.
const EXPIRES: u64 = NOW + 2 * 60 * 60 * 1000;

/// A terminal with no person at it: answers are queued, waits are recorded rather
/// than slept, and the clock advances by each recorded wait.
struct Scripted {
    answers: Mutex<Vec<String>>,
    waited: Mutex<Vec<u64>>,
    now: Cell<u64>,
    shown: Mutex<String>,
    asked: Mutex<Vec<String>>,
}

impl Scripted {
    fn new(answers: &[&str]) -> Self {
        Self {
            answers: Mutex::new(answers.iter().map(|a| (*a).to_owned()).collect()),
            waited: Mutex::new(Vec::new()),
            now: Cell::new(NOW),
            shown: Mutex::new(String::new()),
            asked: Mutex::new(Vec::new()),
        }
    }

    fn waited(&self) -> Vec<u64> {
        self.waited.lock().unwrap().clone()
    }
}

impl Terminal for Scripted {
    fn prompt(&self, label: &str) -> Result<String, DevicesError> {
        self.asked.lock().unwrap().push(label.to_owned());
        let mut answers = self.answers.lock().unwrap();
        if answers.is_empty() {
            return Err(DevicesError::NeedsTerminal);
        }
        Ok(answers.remove(0))
    }

    fn now_ms(&self) -> u64 {
        self.now.get()
    }

    fn show(&self, text: &str) {
        self.shown.lock().unwrap().push_str(text);
    }

    fn show_list(&self, text: &str, _: bool) -> std::io::Result<()> {
        self.show(text);
        Ok(())
    }

    async fn wait(&self, seconds: u64) {
        self.waited.lock().unwrap().push(seconds);
        self.now.set(self.now.get() + seconds * 1000);
    }

    fn interactive(&self) -> bool {
        true
    }
}

/// A stand-in `ck-auth` that signs with the test machine key in a subprocess, so the
/// commands run the same `VaultSigner` path a person's vault does. `sign` is answered,
/// and the vault key's public key is read from that one reply. `list` is answered only if a
/// test has written the vault's entries with [`StateHome::vault_holds`].
#[cfg(unix)]
fn fake_vault(root: &std::path::Path) -> PathBuf {
    let script = root.join("ck-auth");
    let log = root.join("signed-payloads");
    let exe = format!("{:?}", std::env::current_exe().unwrap().to_string_lossy());
    let content = format!(
        r#"#!/usr/bin/env python3
import json, os, pathlib, signal, subprocess, sys, time
args = sys.argv[1:]
ids = pathlib.Path(__file__).with_name("vault-ids.json")
checklist = pathlib.Path(__file__).with_name("vault-checklist.json")
if args[0] == "secret" and checklist.exists():
    settings = json.loads(checklist.read_text())
    verb = args[1]
    with checklist.with_suffix(".calls").open("a") as calls:
        calls.write(json.dumps(args) + "\n")
    assert sys.stdin.buffer.read() == b"", "checklist received input"
    if verb == "copies-check":
        log = pathlib.Path({log:?})
        assert b"cortexkit-machine-removal-authorize|" not in log.read_bytes()
    if verb == "copies" and "confirmed" in settings:
        assert pathlib.Path(settings["confirmed"]).exists(), "names read before the decision"
    result = settings[verb]
    if result == "hang":
        signal.alarm(12)
        signal.pause()
        sys.exit(1)
    if result == "usage":
        print("error: unknown command; Usage: ck-auth secret", file=sys.stderr)
        sys.exit(2)
    print(json.dumps(result))
    sys.exit(settings.get("exit_status", {{}}).get(verb, 0))
if args == ["list", "--json"] and ids.exists():
    credentials = [dict(id=i, state="active") for i in json.loads(ids.read_text())]
    print(json.dumps(dict(v=1, credentials=credentials)))
    sys.exit(0)
assert args[0] == "sign", args
assert args[1] == "--id" and args[3:] == ["--payload-file", "-"], args
assert args[2] == "signing:ck-account-machine:1", args
payload = sys.stdin.buffer.read()
with open({log:?}, "ab") as log:
    log.write(payload + b"\n")
refusal = pathlib.Path(__file__).with_name("approval-refusal")
wait_path = pathlib.Path(__file__).with_name("approval-vault-pid")
if payload.startswith(b"cortexkit-machine-approve|v1|") and wait_path.exists():
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    wait_path.write_text(str(os.getpid()))
    time.sleep(20)
    sys.exit(1)
if payload.startswith(b"cortexkit-machine-approve|v1|") and refusal.exists():
    print("private vault diagnostic", file=sys.stderr)
    sys.exit(int(refusal.read_text()))
r = subprocess.run([{exe}, "--ignored", "--exact", "device_vault_signing_subprocess", "--nocapture"], input=payload, capture_output=True, check=True)
lines = (r.stdout + r.stderr).decode().splitlines()
print(next(l for l in lines if l.startswith("{{")))
"#,
    );
    fs::write(&script, content).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    script
}

#[cfg(windows)]
fn fake_vault(root: &std::path::Path) -> PathBuf {
    platform::native_vault(root, json!({"mode":"device", "seed":hex(&SEED)}))
}

// Unix scripts call this libtest entry point; Windows uses the native fixture.
#[cfg(unix)]
#[test]
#[ignore]
fn device_vault_signing_subprocess() {
    use std::io::Read;

    let mut payload = Vec::new();
    std::io::stdin().read_to_end(&mut payload).unwrap();
    let signature = TestSigner.sign(&payload).unwrap();
    println!(
        "{}",
        json!({
            "key_id": signature.key_id,
            "public_key_hex": signature.public_key_hex,
            "signature_hex": signature.signature_hex,
        })
    );
}

fn temp_state_home() -> tempfile::TempDir {
    let dir = platform::tempdir();
    fs::create_dir_all(dir.path().join("cortexkit/account")).unwrap();
    dir
}

fn machine_state() -> Machine {
    Machine {
        account: ACCOUNT.into(),
        key_id: Some(KEY_ID.into()),
        public_key_hex: COMPUTER_PUBLIC.into(),
        label: "Vector workstation".into(),
        vault_key_id: Some("signing:ck-account-machine:1".into()),
        enrollment_jti: None,
        signin_method: None,
    }
}

fn pending_state(
    token: &str,
    expires: Option<u64>,
) -> cortexkit_account_cli::enrollment_state::Pending {
    cortexkit_account_cli::enrollment_state::Pending {
        service_origin: None,
        loaded: None,
        write_id: None,
        target_machine_key_id: None,
        account: ACCOUNT.into(),
        device_id: ENROLLMENT_ID.into(),
        ed25519_pubkey_hex: public_key(SEED),
        approval_fingerprint: fingerprint(&public_key(SEED)),
        enrollment_token: zeroize::Zeroizing::new(token.to_owned()),
        token_expires_at_ms: expires,
        pair: None,
    }
}

fn bind_pending(home: &StateHome, client: &cortexkit_account_cli::client::AccountClient) {
    let path = home.enrollment_path();
    let mut pending = cortexkit_account_cli::enrollment_state::load(&path)
        .unwrap()
        .unwrap();
    pending.service_origin = Some(client.url("/").unwrap().origin().ascii_serialization());
    cortexkit_account_cli::enrollment_state::save(&path, &pending).unwrap();
}

fn unhex32(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn verify(payload: Vec<u8>, signature_hex: &str, public_hex: &str) {
    let key_bytes: [u8; 32] = unhex32(public_hex).try_into().unwrap();
    let signature = ed25519_dalek::Signature::from_slice(&unhex32(signature_hex)).unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)
        .unwrap()
        .verify_strict(&payload, &signature)
        .expect("the signature must verify over the exact transcript");
}

fn action_challenge(view: &Value, action: &str) -> Value {
    let transcript = format!(
        "cortexkit-machine-{action}|v1|account.cortexkit.io|{ACCOUNT}|0|{}|{ENROLLMENT_ID}|{}|{}|{}|-|-|-|machine|{KEY_ID}|3|-|{CHALLENGE_ID}|{NONCE}|1800000300000",
        view["roster"].as_str().unwrap(),
        view["state_version"].as_str().unwrap(),
        view["device_id"].as_str().unwrap(),
        view["fingerprint"].as_str().unwrap(),
    );
    let mut challenge = json!({
        "challenge_id": CHALLENGE_ID,
        "nonce": NONCE,
        "expires_at_ms": "1800000300000",
        "account": ACCOUNT,
        "lifecycle_generation": "0",
        "enrollment_id": view["enrollment_id"],
        "enrollment_version": view["state_version"],
        "action": action,
        "target_roster": view["roster"],
        "target_device_id": view["device_id"],
        "target_approval_fingerprint": view["fingerprint"],
        "ed25519_pubkey_hex": view["ed25519_pubkey_hex"],
        "approver_roster": "machine",
        "approver_device_id": KEY_ID,
        "approver_generation": "3",
        "actor_key_id": "-",
        "predecessor": Value::Null,
        "transcript": transcript
    });
    if let Some(x) = view.get("x25519_pubkey_hex") {
        challenge["x25519_pubkey_hex"] = x.clone();
    }
    challenge
}

fn possession(purpose: &str) -> Value {
    json!({
        "purpose": purpose,
        "challenge_id": CHALLENGE_ID,
        "nonce": NONCE,
        "expires_at_ms": EXPIRES.to_string(),
        "account": ACCOUNT,
        "lifecycle_generation": "0",
        "enrollment_id": ENROLLMENT_ID,
        "enrollment_version": "1",
        "target_approval_generation": "1",
        "owner_generation": "2",
        "target_roster": "machine",
        "target_device_id": KEY_ID,
        "target_approval_fingerprint": fingerprint(&public_key(SEED)),
        "ed25519_pubkey_hex": public_key(SEED),
        "transcript": format!(
            "cortexkit-machine-{purpose}|v1|account.cortexkit.io|{ACCOUNT}|0|{ENROLLMENT_ID}|1|1|2|{}|{CHALLENGE_ID}|{NONCE}|{EXPIRES}",
            fingerprint(&public_key(SEED))
        )
    })
}

fn token_steps() -> Vec<support::standin::Step> {
    token_steps_for(KEY_ID)
}

fn token_steps_for(key_id: &'static str) -> Vec<support::standin::Step> {
    vec![
        Step::new("POST", "/v1/machine/token/challenge", token_challenge_for(key_id))
        .expect(move |request| {
            exactly(request.body(), &["key_id", "aud"]);
            assert_eq!(request.body()["key_id"], key_id);
            assert_eq!(request.body()["aud"], "cortexkit-account");
        }),
        Step::new("POST", "/v1/machine/token", json!({"jwt": WORKER_JWT})).expect(move |request| {
            exactly(request.body(), &["key_id", "aud", "challenge", "sig_hex"]);
            let expected = format!(
                "cortexkit-device-auth|v1|account.cortexkit.io|{ACCOUNT}|{key_id}|{}|cortexkit-account",
                sealed_worker_challenge_for(key_id)
            );
            verify(
                expected.into_bytes(),
                request.body()["sig_hex"].as_str().unwrap(),
                &public_key(SEED),
            );
        }),
    ]
}

fn keys_step(keys: Value) -> Step {
    Step::new("GET", "/v1/machine/keys", json!({"keys": keys})).expect(|request| {
        assert!(request.bearer() == Some(WORKER_JWT));
        assert!(request.raw_body.is_empty());
    })
}

const LINKED_KEYS_ROUTE: &str = "/v1/machine/keys?linked=1";

fn linked_keys_step(keys: Value) -> Step {
    let mut step = keys_step(keys);
    step.path = LINKED_KEYS_ROUTE.into();
    step
}

#[cfg(feature = "test-seam")]
fn callosum_list_helper_path(home: &std::path::Path) -> PathBuf {
    platform::vault_path(&home.join("callosum-list"))
}

#[cfg(feature = "test-seam")]
fn callosum_list_helper(home: &std::path::Path, mut step: Value) -> PathBuf {
    let root = home.join("callosum-list");
    fs::create_dir(&root).unwrap();
    step["step"] = json!("devices-list");
    step["exit"] = json!(0);
    fs::write(root.join("callosum-steps.json"), json!([step]).to_string()).unwrap();
    platform::native_vault(&root, json!({"mode":"pair-login"}))
}

#[cfg(feature = "test-seam")]
fn linked_key(mut key: Value, device_id: &str) -> Value {
    key["linked"] = json!({"roster":"rendezvous", "device_id":device_id});
    key
}

fn account_methods_step(methods: Value) -> Step {
    Step::new(
        "GET",
        "/v1/machine/account",
        json!({"account_id": ACCOUNT, "created_at_ms": 1_800_000_000_000u64, "methods": methods}),
    )
    .expect(|request| assert!(request.bearer() == Some(WORKER_JWT)))
}

fn live_key(id: &str, label: &str, last_used: Option<u64>) -> Value {
    json!({
        "key_id": id, "label": label, "public_key": COMPUTER_PUBLIC,
        "fingerprint": fingerprint(COMPUTER_PUBLIC), "created_at_ms": 1_800_000_000_000u64,
        "last_used_at_ms": last_used, "revoked_at_ms": null
    })
}

fn devices<'a>(
    server: &'a StandIn,
    client: &'a cortexkit_account_cli::client::AccountClient,
) -> Devices<'a> {
    Devices {
        client,
        base_url: &server.base,
        relay_base_url: &server.base,
        no_browser: true,
        paste: true,
    }
}

/// Pins the state folder this command reads. The commands take their paths from the
/// environment, as the real binary does, so one test at a time sets it.
struct StateHome {
    _dir: tempfile::TempDir,
    _environment: MutexGuard<'static, ()>,
    old_state_home: Option<OsString>,
    old_auth_bin: Option<OsString>,
    old_ck_bin: Option<OsString>,
}

static STATE_ENVIRONMENT: Mutex<()> = Mutex::new(());

impl StateHome {
    fn with_machine() -> Self {
        let home = Self::without_machine();
        machine_state().save(&home.machine_path()).unwrap();
        home
    }

    fn without_machine() -> Self {
        // Drop restores both variables even after a test panics, so a previous
        // failure must not prevent the next test from getting its own state folder.
        let environment = STATE_ENVIRONMENT
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let old_state_home = std::env::var_os(platform::STATE_ENV);
        let old_auth_bin = std::env::var_os("CK_AUTH_BIN");
        let old_ck_bin = std::env::var_os("CK_BIN");
        let dir = temp_state_home();
        let vault = fake_vault(dir.path());
        std::env::set_var(platform::STATE_ENV, dir.path());
        std::env::set_var("CK_AUTH_BIN", vault);
        // No test here needs Connected Devices, and none may ask the real one.
        std::env::set_var("CK_BIN", dir.path().join("absent-ck"));
        Self {
            _dir: dir,
            _environment: environment,
            old_state_home,
            old_auth_bin,
            old_ck_bin,
        }
    }

    fn vault_holds(&self, ids: &[&str]) {
        fs::write(
            self._dir.path().join("vault-ids.json"),
            json!(ids).to_string(),
        )
        .unwrap();
    }

    fn machine_path(&self) -> PathBuf {
        self._dir.path().join("cortexkit/account/machine.json")
    }

    fn enrollment_path(&self) -> PathBuf {
        self._dir.path().join("cortexkit/account/enrollment.json")
    }
}

impl Drop for StateHome {
    fn drop(&mut self) {
        for (name, old) in [
            (platform::STATE_ENV, &self.old_state_home),
            ("CK_AUTH_BIN", &self.old_auth_bin),
            ("CK_BIN", &self.old_ck_bin),
        ] {
            match old {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

#[tokio::test]
async fn approve_signs_the_machine_action_family_over_a_fresh_challenge() {
    let home = StateHome::with_machine();
    let target = public_key([9; 32]);
    let view = machine_enrollment(ENROLLMENT_ID, &target, "pending");
    let mut steps = token_steps();
    steps.push(
        Step::new(
            "GET",
            "/v1/machine/approvals",
            json!({"enrollments": [view.clone()], "cursor": null}),
        )
        .expect(|request| assert_eq!(request.bearer(), Some(WORKER_JWT))),
    );
    steps.push(
        Step::new(
            "POST",
            format!("/v1/machine/approvals/{ENROLLMENT_ID}/challenge"),
            action_challenge(&view, "approve"),
        )
        .expect(|request| {
            exactly(
                request.body(),
                &[
                    "action",
                    "target_roster",
                    "target_approval_fingerprint",
                    "enrollment_version",
                ],
            );
            assert_eq!(request.body()["action"], "approve");
            assert_eq!(request.body()["enrollment_version"], "1");
            assert_eq!(request.body()["target_roster"], "machine");
        }),
    );
    let target_for_signature = target.clone();
    steps.push(
        Step::new(
            "POST",
            format!("/v1/machine/approvals/{ENROLLMENT_ID}/approve"),
            json!({"enrollment": machine_enrollment(ENROLLMENT_ID, &target, "active")}),
        )
        .expect(move |request| {
            exactly(request.body(), &["challenge_id", "signature"]);
            let expected = format!(
                "cortexkit-machine-approve|v1|account.cortexkit.io|{ACCOUNT}|0|machine|{ENROLLMENT_ID}|1|{OTHER_KEY_ID}|{}|-|-|-|machine|{KEY_ID}|3|-|{CHALLENGE_ID}|{NONCE}|1800000300000",
                fingerprint(&target_for_signature)
            );
            verify(
                expected.into_bytes(),
                request.body()["signature"].as_str().unwrap(),
                &public_key(SEED),
            );
        }),
    );
    let server = StandIn::new(steps);
    let client = server.client();
    let terminal = Scripted::new(&[&code(&target)]);
    let outcome = devices(&server, &client)
        .approve(ENROLLMENT_ID, &terminal)
        .await;
    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(terminal
        .shown
        .lock()
        .unwrap()
        .contains("The Credential Vault may now ask you to verify it's you.\n"));
    assert!(terminal.waited().is_empty());
    server.finish();
    let _ = home;
}

#[cfg(unix)]
#[tokio::test]
async fn approve_verification_refusals_do_not_send_or_expose_vault_diagnostics() {
    for (exit_code, expected) in [
        (7, "You didn't confirm that it's you, so nothing was approved."),
        (8, "This computer couldn't ask you to verify it's you, so nothing was approved. You can approve on another of your devices."),
    ] {
        let home = StateHome::with_machine();
        fs::write(home._dir.path().join("approval-refusal"), exit_code.to_string()).unwrap();
        let target = public_key([9; 32]);
        let view = machine_enrollment(ENROLLMENT_ID, &target, "pending");
        let mut steps = token_steps();
        steps.push(Step::new("GET", "/v1/machine/approvals", json!({"enrollments": [view.clone()], "cursor": null})));
        steps.push(Step::new("POST", format!("/v1/machine/approvals/{ENROLLMENT_ID}/challenge"), action_challenge(&view, "approve")));
        let server = StandIn::new(steps);
        let client = server.client();
        let terminal = Scripted::new(&[&code(&target)]);
        let error = devices(&server, &client).approve(ENROLLMENT_ID, &terminal).await.unwrap_err();
        assert_eq!(error.to_string(), expected);
        assert!(!error.to_string().contains("private vault diagnostic"));
        server.finish();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn only_the_service_decides_that_an_approval_came_too_late() {
    let home = StateHome::with_machine();
    let target = public_key([9; 32]);
    let view = machine_enrollment(ENROLLMENT_ID, &target, "pending");
    let mut challenge = action_challenge(&view, "approve");
    // In the past by this computer's clock, as on a computer whose clock runs ahead.
    challenge["expires_at_ms"] = json!("1");
    let mut steps = token_steps();
    steps.push(Step::new(
        "GET",
        "/v1/machine/approvals",
        json!({"enrollments": [view], "cursor": null}),
    ));
    steps.push(Step::new(
        "POST",
        format!("/v1/machine/approvals/{ENROLLMENT_ID}/challenge"),
        challenge,
    ));
    steps.push(
        Step::new(
            "POST",
            format!("/v1/machine/approvals/{ENROLLMENT_ID}/approve"),
            json!({}),
        )
        .refusal(409, "challenge_expired"),
    );
    let server = StandIn::new(steps);
    let client = server.client();
    let terminal = Scripted::new(&[&code(&target)]);
    let error = devices(&server, &client)
        .approve(ENROLLMENT_ID, &terminal)
        .await
        .unwrap_err();
    assert_eq!(
        cortexkit_account_cli::devices::describe(&error).as_deref(),
        Some("This confirmation can't be used any more. Run the command again for a new one. (challenge_expired, HTTP 409)")
    );
    let signed = fs::read_to_string(home._dir.path().join("signed-payloads")).unwrap();
    assert!(signed.contains("cortexkit-machine-approve|v1|"));
    server.finish();
}

/// The retyped code is the one thing standing between a person and approving a request
/// they did not expect, so a mismatch refuses before any challenge is requested.
#[tokio::test]
async fn approve_refuses_a_retyped_code_that_does_not_match() {
    let _home = StateHome::with_machine();
    let target = public_key([9; 32]);
    let view = machine_enrollment(ENROLLMENT_ID, &target, "pending");
    let mut steps = token_steps();
    steps.push(Step::new(
        "GET",
        "/v1/machine/approvals",
        json!({"enrollments": [view], "cursor": null}),
    ));
    let server = StandIn::new(steps);
    let client = server.client();
    let wrong = if code(&target) == "0000-0000-0000" {
        "1111-1111-1111"
    } else {
        "0000-0000-0000"
    };
    let terminal = Scripted::new(&[wrong]);
    let error = devices(&server, &client)
        .approve(ENROLLMENT_ID, &terminal)
        .await
        .unwrap_err();
    assert!(
        matches!(error, DevicesError::CodeMismatch),
        "a wrong code must refuse approval: {error}"
    );
    server.finish();
}

#[test]
fn a_matching_code_is_accepted_in_any_group_form_only() {
    let terminal = Scripted::new(&[
        "5409-6318-7797",
        "540963187797",
        "5409 6318 7797",
        "5409-6318-7798",
        "yes",
    ]);
    for _ in 0..3 {
        confirm_code("540963187797".into(), &terminal).unwrap();
    }
    for _ in 0..2 {
        assert!(matches!(
            confirm_code("540963187797".into(), &terminal),
            Err(DevicesError::CodeMismatch)
        ));
    }
}

#[tokio::test]
async fn list_acks_every_notice_with_its_own_family_body() {
    let _home = StateHome::with_machine();
    let target = public_key([9; 32]);
    let enrollment = machine_enrollment(ENROLLMENT_ID, &target, "pending");
    let removal = machine_removal("pending");
    let merge = merge_view("pending");
    let mut steps = token_steps();
    steps.push(Step::new(
        "GET",
        "/v1/machine/approvals",
        json!({"enrollments": [enrollment.clone()], "cursor": null}),
    ));
    steps.push(Step::new(
        "GET",
        "/v1/machine/removals",
        json!({"removals": [removal.clone()], "cursor": null}),
    ));
    steps.push(Step::new(
        "GET",
        "/v1/machine/notices?accept=account-deletion-v1",
        json!({"notices": [
            notice("device-approval-v1", enrollment, ENROLLMENT_ID, "1"),
            notice("device-removal-v1", removal, REMOVAL_ID, "1"),
            notice("device-merge-v1", merge.clone(), MERGE_ID, "2")
        ], "cursor": null}),
    ));
    steps.push(Step::new(
        "GET",
        "/v1/machine/merges",
        json!({"merges": [merge], "cursor": null}),
    ));
    // Notices are acknowledged only once the page with them is on the screen, and that page
    // starts with the computers.
    steps.push(linked_keys_step(json!([])));
    let ack = json!({"acknowledged": true, "notice_id": NOTICE_ID, "server_seq": "7"});
    steps.push(
        Step::new(
            "POST",
            format!("/v1/machine/notices/{NOTICE_ID}/ack"),
            ack.clone(),
        )
        .expect(|request| {
            // The machine inbox ack has exactly these four members in the frozen
            // device-approval design's public-route inventory,
            // unlike the separate WebSocket control-frame acknowledgements.
            exactly(
                request.body(),
                &["server_seq", "kind", "operation_id", "state_version"],
            );
            assert_eq!(request.body()["operation_id"], ENROLLMENT_ID);
            assert_eq!(request.body()["state_version"], "1");
            assert_eq!(request.body()["server_seq"], "7");
            assert_eq!(request.body()["kind"], "device-approval-v1");
        }),
    );
    steps.push(
        Step::new(
            "POST",
            format!("/v1/machine/notices/{NOTICE_ID}/ack"),
            ack.clone(),
        )
        .expect(|request| {
            exactly(
                request.body(),
                &["server_seq", "kind", "operation_id", "state_version"],
            );
            assert_eq!(request.body()["operation_id"], REMOVAL_ID);
            assert_eq!(request.body()["state_version"], "1");
            assert_eq!(request.body()["server_seq"], "7");
            assert_eq!(request.body()["kind"], "device-removal-v1");
        }),
    );
    steps.push(
        Step::new("POST", format!("/v1/machine/notices/{NOTICE_ID}/ack"), ack).expect(|request| {
            exactly(
                request.body(),
                &["server_seq", "kind", "operation_id", "state_version"],
            );
            assert_eq!(request.body()["operation_id"], MERGE_ID);
            assert_eq!(request.body()["state_version"], "2");
            assert_eq!(request.body()["server_seq"], "7");
            assert_eq!(request.body()["kind"], "device-merge-v1");
        }),
    );
    let server = StandIn::new(steps);
    let client = server.client();
    devices(&server, &client)
        .list(&Scripted::new(&[]), false)
        .await
        .unwrap();
    server.finish();
}

#[test]
fn devices_list_shows_held_links_even_when_the_notice_inbox_is_empty() {
    let _home = StateHome::with_machine();
    let mut steps = token_steps();
    steps.extend([
        Step::new(
            "GET",
            "/v1/machine/approvals",
            json!({"enrollments": [], "cursor": null}),
        ),
        Step::new(
            "GET",
            "/v1/machine/removals",
            json!({"removals": [], "cursor": null}),
        ),
        Step::new(
            "GET",
            "/v1/machine/notices?accept=account-deletion-v1",
            json!({"notices": [], "cursor": null}),
        ),
        Step::new(
            "GET",
            "/v1/machine/merges",
            json!({"merges": [merge_view("pending")], "cursor": null}),
        )
        .expect(|request| {
            assert_eq!(request.bearer(), Some(WORKER_JWT));
            assert!(request.raw_body.is_empty());
            assert!(request.query.is_none());
        }),
    ]);
    steps.push(linked_keys_step(json!([])).refusal(404, "not_found"));
    steps.push(keys_step(json!([])).refusal(404, "not_found"));
    let server = StandIn::new(steps);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            &server.base,
            "--no-browser",
            "devices",
            "list",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("Another account is going to be merged into yours."),
        "{text}"
    );
    assert!(
        text.contains(&format!("run: ck account link cancel {MERGE_ID}\n")),
        "{text}"
    );
    assert!(text.contains("No recent changes."), "{text}");
    assert!(text.contains("Could not read the computer list."), "{text}");
    server.finish();
}

#[test]
fn devices_list_starts_with_the_live_computers_and_sanitizes_their_names() {
    let _home = StateHome::with_machine();
    let mut steps = token_steps();
    steps.extend(reply_roster(vec![], vec![]));
    steps.push(Step::new(
        "GET",
        "/v1/machine/merges",
        json!({"merges": [], "cursor": null}),
    ));
    let mut revoked = live_key(ENROLLMENT_ID, "Gone computer", None);
    revoked["revoked_at_ms"] = json!(1_800_000_000_001u64);
    steps.push(linked_keys_step(json!([
        live_key(KEY_ID, "Here", None),
        live_key(
            OTHER_KEY_ID,
            &format!("Other\u{1b}\n computer {WORKER_JWT}"),
            Some(1_800_000_000_001)
        ),
        revoked,
    ])));
    let server = StandIn::new(steps);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["--base-url", &server.base, "devices", "list"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    let (computers, requests) = text
        .strip_prefix("Computers in your account:\n")
        .unwrap()
        .split_once("\n\n")
        .unwrap();
    assert!(
        requests.contains("Nothing is waiting for approval, removal or linking."),
        "{text}"
    );
    assert!(requests.contains("No recent changes."), "{text}");
    let lines: Vec<_> = computers.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(
        lines[0].starts_with(&format!("  Here ({KEY_ID}) (this computer) — added ")),
        "{text}"
    );
    assert!(lines[0].ends_with("; never used"), "{text}");
    assert!(
        lines[1].starts_with(&format!("  [unavailable] ({OTHER_KEY_ID}) — added ")),
        "{text}"
    );
    assert!(lines[1].contains("; last used "), "{text}");
    assert!(
        !computers.contains(['\u{1b}']) && !computers.contains(WORKER_JWT),
        "{text}"
    );
    server.finish();
}

/// A cursor is opaque: each of its characters has to arrive, also those with a meaning in a
/// query.
const SPECIAL_CURSOR: &str = "seq+7&accept=?";

/// The notice cursor is a resume position that the server returns with every page,
/// including the empty one after the last notice. Reading stops at that empty page;
/// following the cursor until it disappears would repeat the request without end.
#[test]
fn devices_list_stops_reading_notices_at_the_first_empty_page() {
    let _home = StateHome::with_machine();
    let target = public_key([9; 32]);
    let enrollment = machine_enrollment(ENROLLMENT_ID, &target, "pending");
    let mut steps = token_steps();
    steps.extend([
        Step::new(
            "GET",
            "/v1/machine/approvals",
            json!({"enrollments": [], "cursor": null}),
        ),
        Step::new(
            "GET",
            "/v1/machine/removals",
            json!({"removals": [], "cursor": null}),
        ),
        Step::new(
            "GET",
            "/v1/machine/notices?accept=account-deletion-v1",
            json!({"notices": [notice("device-approval-v1", enrollment, ENROLLMENT_ID, "1")], "cursor": SPECIAL_CURSOR}),
        )
        .expect(|request| assert_eq!(request.query.as_deref(), Some("accept=account-deletion-v1"))),
        Step::new(
            "GET",
            "/v1/machine/notices?accept=account-deletion-v1&cursor=seq%2B7%26accept%3D%3F",
            json!({"notices": [], "cursor": SPECIAL_CURSOR}),
        ),
        Step::new(
            "GET",
            "/v1/machine/merges",
            json!({"merges": [], "cursor": null}),
        ),
        linked_keys_step(json!([])),
        Step::new(
            "POST",
            format!("/v1/machine/notices/{NOTICE_ID}/ack"),
            json!({"acknowledged": true, "notice_id": NOTICE_ID, "server_seq": "7"}),
        ),
    ]);
    let server = StandIn::new(steps);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            &server.base,
            "--no-browser",
            "devices",
            "list",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    server.finish();
}

fn reject_notice_opt_in() -> Step {
    Step::new(
        "GET",
        "/v1/machine/notices?accept=account-deletion-v1",
        Value::Null,
    )
    .refusal(400, "invalid_request")
}

#[test]
fn devices_list_falls_back_to_legacy_notice_pages_once() {
    let _home = StateHome::with_machine();
    let enrollment = machine_enrollment(ENROLLMENT_ID, &public_key([9; 32]), "pending");
    let mut steps = token_steps();
    steps.extend([
        Step::new("GET", "/v1/machine/approvals", json!({"enrollments":[], "cursor":null})),
        Step::new("GET", "/v1/machine/removals", json!({"removals":[], "cursor":null})),
        reject_notice_opt_in(),
        Step::new("GET", "/v1/machine/notices", json!({
            "notices":[notice("device-approval-v1", enrollment, ENROLLMENT_ID, "1")], "cursor":SPECIAL_CURSOR
        })).expect(|request| assert_eq!(request.bearer(), Some(WORKER_JWT))),
        Step::new("GET", "/v1/machine/notices?cursor=seq%2B7%26accept%3D%3F", json!({"notices":[], "cursor":SPECIAL_CURSOR})),
        Step::new("GET", "/v1/machine/merges", json!({"merges":[], "cursor":null})),
        linked_keys_step(json!([])),
        Step::new("POST", format!("/v1/machine/notices/{NOTICE_ID}/ack"), json!({
            "acknowledged":true, "notice_id":NOTICE_ID, "server_seq":"7"
        })).expect(|request| assert_eq!(request.body(), &json!({
            "server_seq":"7", "kind":"device-approval-v1", "operation_id":ENROLLMENT_ID, "state_version":"1"
        }))),
    ]);
    let server = StandIn::new(steps);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["--base-url", &server.base, "devices", "list"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains(&format!("ck account devices approve {ENROLLMENT_ID}\n")),
        "{text}"
    );
    assert_eq!(server.requests().len(), 10);
    server.finish();
}

#[tokio::test]
async fn held_link_list_is_closed_requires_null_cursor_and_decimal_strings() {
    use cortexkit_account_cli::approval::Principal;

    let valid = json!({"merges": [merge_view("pending"), merge_view("closing")], "cursor": null});
    let mut malformed = Vec::new();
    for field in [
        "primary_lifecycle_generation",
        "secondary_lifecycle_generation",
        "state_version",
        "created_at_ms",
        "execute_after_ms",
    ] {
        let mut reply = valid.clone();
        reply["merges"][0][field] = json!(1);
        malformed.push(reply);
    }
    for cursor in [json!("next-page"), json!(0), json!({})] {
        let mut reply = valid.clone();
        reply["cursor"] = cursor;
        malformed.push(reply);
    }
    for field in ["cursor", "merges"] {
        let mut reply = valid.clone();
        reply.as_object_mut().unwrap().remove(field);
        malformed.push(reply);
    }
    for field in ["merge_id", "automatic_hold"] {
        let mut reply = valid.clone();
        reply["merges"][0].as_object_mut().unwrap().remove(field);
        malformed.push(reply);
    }
    let mut extra_top = valid.clone();
    extra_top["extra"] = json!(true);
    malformed.push(extra_top);
    let mut extra_view = valid.clone();
    extra_view["merges"][0]["extra"] = json!(true);
    malformed.push(extra_view);
    let mut foreign_account = valid.clone();
    foreign_account["merges"][0]["primary_account"] = json!(OTHER_KEY_ID);
    malformed.push(foreign_account);
    let mut terminal = valid.clone();
    terminal["merges"][0]["state"] = json!("cancelled");
    malformed.push(terminal);

    for (reply, accepted) in [(json!({"merges": [], "cursor": null}), true), (valid, true)]
        .into_iter()
        .chain(malformed.into_iter().map(|reply| (reply, false)))
    {
        let expected = reply.clone();
        let mut steps = token_steps();
        steps.push(
            Step::new("GET", "/v1/machine/merges", reply).expect(|request| {
                assert_eq!(request.bearer(), Some(WORKER_JWT));
                assert!(request.raw_body.is_empty());
                assert!(request.query.is_none());
            }),
        );
        let server = StandIn::new(steps);
        let client = server.client();
        let principal = Principal::new(&client, machine_state(), &TestSigner)
            .await
            .unwrap();
        let result = principal.merges(&client).await;
        assert_eq!(
            result.is_ok(),
            accepted,
            "reply: {expected}; result: {result:?}"
        );
        if let Ok(merges) = result {
            assert_eq!(merges.len(), expected["merges"].as_array().unwrap().len());
        }
        server.finish();
    }
}

/// The held-link list is pinned to recorded replies from the account service's merge routes,
/// not to hand-written ones, so a field the server adds or retypes fails here first.
#[tokio::test]
async fn held_link_list_decodes_recorded_merge_replies() {
    use cortexkit_account_cli::approval::Principal;
    use sha2::{Digest, Sha256};

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/device-approval-server/merge-list-replies.json");
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(
        hex(&Sha256::digest(&bytes)),
        "120b91e7a156c88109d8d056c855626d6b0dc549487b5394b9418ffc345392d1",
        "the vendored file must stay byte-identical to the recorded service replies"
    );
    let cases: Vec<Value> = serde_json::from_slice(&bytes).unwrap();
    let mut seen = Vec::new();
    for case in cases
        .iter()
        .filter(|case| case["route"] == "/v1/machine/merges")
    {
        assert_eq!(case["status"], 200);
        let reply: Value = serde_json::from_str(case["reply_bytes"].as_str().unwrap()).unwrap();
        let mut steps = token_steps();
        steps.push(Step::new("GET", "/v1/machine/merges", reply.clone()));
        let server = StandIn::new(steps);
        let client = server.client();
        let principal = Principal::new(&client, machine_state(), &TestSigner)
            .await
            .unwrap();
        let merges = principal
            .merges(&client)
            .await
            .unwrap_or_else(|error| panic!("case {}: {error:?}", case["case"]));
        assert_eq!(merges.len(), reply["merges"].as_array().unwrap().len());
        server.finish();
        seen.push(case["case"].as_str().unwrap().to_owned());
    }
    seen.sort();
    assert_eq!(seen, ["empty", "non-enforced", "two-item"]);
}

/// Receipt is not approval: an ack for a notice whose view names another operation is
/// refused, and the page is not acknowledged at all.
#[tokio::test]
async fn a_notice_whose_view_names_another_operation_is_never_acknowledged() {
    let _home = StateHome::with_machine();
    let enrollment = machine_enrollment(ENROLLMENT_ID, &public_key([9; 32]), "pending");
    let mut steps = token_steps();
    steps.push(Step::new(
        "GET",
        "/v1/machine/approvals",
        json!({"enrollments": [], "cursor": null}),
    ));
    steps.push(Step::new(
        "GET",
        "/v1/machine/removals",
        json!({"removals": [], "cursor": null}),
    ));
    steps.push(Step::new(
        "GET",
        "/v1/machine/notices?accept=account-deletion-v1",
        json!({"notices": [notice("device-approval-v1", enrollment, REMOVAL_ID, "1")], "cursor": null}),
    ));
    steps.push(Step::new(
        "GET",
        "/v1/machine/merges",
        json!({"merges": [], "cursor": null}),
    ));
    // There is no acknowledgement for the rejected notice; the next request must read the keys.
    steps.push(linked_keys_step(json!([])));
    let server = StandIn::new(steps);
    let client = server.client();
    devices(&server, &client)
        .list(&Scripted::new(&[]), false)
        .await
        .unwrap();
    server.finish();
}

/// Both worker-token and relay-permit steps answer a pending key with 403
/// `device_pending`; the CLI must say the computer is waiting, with its code.
#[tokio::test]
async fn device_pending_on_the_exchange_shows_the_waiting_computer_not_an_auth_failure() {
    let home = StateHome::with_machine();
    cortexkit_account_cli::enrollment_state::save(
        &home.enrollment_path(),
        &pending_state("t", None),
    )
    .unwrap();
    let server = StandIn::new(vec![Step::new(
        "POST",
        "/v1/machine/token/challenge",
        message_refusal("device_pending"),
    )
    .status(403)]);
    let client = server.client();
    let error = devices(&server, &client)
        .list(&Scripted::new(&[]), false)
        .await
        .unwrap_err();
    let text = pending_notice(&error).expect("a pending refusal has its own sentence");
    assert!(text.contains("waiting for approval"), "{text}");
    assert!(text.contains(&code(&public_key(SEED))), "{text}");
    assert!(
        !text.contains("auth"),
        "a pending key is not an authentication failure: {text}"
    );
    server.finish();
}

#[tokio::test]
async fn device_pending_on_either_permit_step_is_reported_as_pending() {
    let _home = StateHome::with_machine();
    for path in [
        "/v1/machine/relay-credential/challenge",
        "/v1/machine/relay-credential/authorize",
    ] {
        let mut steps = token_steps();
        if path.ends_with("/authorize") {
            steps.push(Step::new(
                "POST",
                "/v1/machine/relay-credential/challenge",
                relay_challenge("01HRZ3NDEKTSV4RRFFQ69G5FAV"),
            ));
        }
        steps.push(Step::new("POST", path, message_refusal("device_pending")).status(403)
            .expect(move |request| {
                assert_eq!(request.bearer(), Some(WORKER_JWT));
                assert_eq!(request.body()["key_id"], KEY_ID);
                assert_eq!(request.body()["source"], "github");
                assert_eq!(request.body()["request_id"], "01HRZ3NDEKTSV4RRFFQ69G5FAV");
                if path.ends_with("/authorize") {
                    exactly(request.body(), &["key_id", "source", "request_id", "challenge", "sig_hex"]);
                    let expected = format!("cortexkit-relay-credential-mint|v1|account.cortexkit.io|{ACCOUNT}|{KEY_ID}|github|01HRZ3NDEKTSV4RRFFQ69G5FAV|{}", request.body()["challenge"].as_str().unwrap());
                    verify(expected.into_bytes(), request.body()["sig_hex"].as_str().unwrap(), COMPUTER_PUBLIC);
                } else {
                    exactly(request.body(), &["key_id", "source", "request_id"]);
                }
            }));
        let server = StandIn::new(steps);
        let client = server.client();
        let error = machine_state()
            .permit(&client, &TestSigner, "01HRZ3NDEKTSV4RRFFQ69G5FAV")
            .await
            .expect_err("a pending key cannot mint a permit");
        let machine::Error::Client(client_error) = &error else {
            panic!("expected the server's own refusal, got {error}");
        };
        let cortexkit_account_cli::client::ClientError::Api { status, code, .. } = client_error
        else {
            panic!("expected the server's own refusal, got {error}");
        };
        assert_eq!(status.as_u16(), 403);
        assert_eq!(code, "device_pending");
        let mapped = cortexkit_account_cli::devices::pending_notice(&DevicesError::Approval(
            cortexkit_account_cli::approval::ApprovalError::Client(
                cortexkit_account_cli::client::ClientError::Api {
                    status: *status,
                    code: code.clone(),
                    pause: None,
                },
            ),
        ))
        .expect("the permit refusal maps to the waiting sentence");
        assert!(mapped.contains("waiting for approval"), "{mapped}");
        assert!(
            mapped.contains(&support::standin::code(COMPUTER_PUBLIC)),
            "{mapped}"
        );
        server.finish();
    }
}

#[tokio::test]
async fn the_protected_delete_uses_the_fresh_human_bearer_and_its_step_up_only() {
    let server = StandIn::new(vec![Step::new(
        "DELETE",
        format!("/v1/machine/keys/{OTHER_KEY_ID}"),
        json!({"status": "pending", "removal": machine_removal("pending")}),
    )
    .expect(|request| {
        assert_eq!(request.bearer(), Some("human.account.jwt"));
        assert_eq!(request.header("ck-step-up"), Some("step-up.attestation"));
        assert!(request.raw_body.is_empty(), "DELETE carries no body");
        assert_ne!(request.bearer(), Some(WORKER_JWT));
    })]);
    let reply = server
        .client()
        .machine_raw(
            reqwest::Method::DELETE,
            &format!("/v1/machine/keys/{OTHER_KEY_ID}"),
            None,
            Some("human.account.jwt"),
            Some("step-up.attestation"),
        )
        .await
        .unwrap();
    assert!(matches!(
        DeleteReply::decode(&reply.body).unwrap(),
        DeleteReply::Pending(_)
    ));
    server.finish();
}

#[tokio::test]
async fn a_delete_refused_as_device_approval_required_is_never_retried_with_the_machine_credential()
{
    let server = StandIn::new(vec![Step::new(
        "DELETE",
        format!("/v1/machine/keys/{OTHER_KEY_ID}"),
        message_refusal("device_approval_required"),
    )
    .status(403)]);
    let reply = server
        .client()
        .machine_raw(
            reqwest::Method::DELETE,
            &format!("/v1/machine/keys/{OTHER_KEY_ID}"),
            None,
            Some("human.account.jwt"),
            Some("step-up.attestation"),
        )
        .await
        .unwrap();
    let (status, code, _) = reply.refusal().expect("a refusal");
    assert_eq!(status.as_u16(), 403);
    assert_eq!(code, "device_approval_required");
    server.finish();
}

fn protected_removal_steps(reply: Value, status: u16, method: &'static str) -> Vec<Step> {
    use ed25519_dalek::Signer;
    use sha2::{Digest, Sha256};

    let ceremony = Arc::new(Mutex::new(json!({})));
    let started = Arc::clone(&ceremony);
    let challenged = Arc::clone(&ceremony);
    let completed = Arc::clone(&ceremony);
    let mut claims = machine::jwt_claims(
        support::vectors()["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == "machine_revoke_other:attestation")
            .unwrap()["compact"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    claims["account"] = json!(ACCOUNT);
    claims["target"] = json!({"account": ACCOUNT, "key_id": OTHER_KEY_ID});
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"test-key-1","typ":"ck-step-up+jwt"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let attestation = format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(support::key().sign(signing_input.as_bytes()).to_bytes())
    );
    let issued = attestation.clone();

    let signed_in = json!({"status": "complete", "account_jwt": "fresh.human.jwt"});
    let mut steps = if method == "passkey" {
        vec![
            Step::new("POST", "/v1/login/passkey/prepare", Value::Null)
                .expect(|request| {
                    assert_eq!(request.body(), &json!({"mode": "authenticate"}));
                    assert_eq!(request.bearer(), None);
                })
                .reply_with(|request| json!({
                    "login_handle": "fresh-removal-login", "mode": "authenticate", "expires_in": 600,
                    "browser_url": format!("http://{}/login/passkey#fresh-removal-login", request.header("host").unwrap()),
                })),
            Step::new("POST", "/v1/login/verify", signed_in).expect(|request| {
                assert!(request.body() == &json!({"login_handle": "fresh-removal-login", "code": "12345678"}));
                assert_eq!(request.bearer(), None);
            }),
        ]
    } else {
        let url = match method {
            "github" => "https://github.com/login/device",
            "google" => "https://www.google.com/device",
            _ => panic!("unsupported test method: {method}"),
        };
        vec![
            Step::new(
                "POST",
                "/v1/login/start",
                json!({
                    "login_handle": "fresh-removal-login", "user_code": "ABCD-EFGH",
                    "verification_uri": url, "interval": 1, "expires_in": 60,
                }),
            )
            .expect(move |request| {
                assert_eq!(request.body(), &json!({"method": method}));
                assert_eq!(request.bearer(), None);
            }),
            Step::new("POST", "/v1/login/poll", signed_in).expect(|request| {
                assert_eq!(
                    request.body(),
                    &json!({"login_handle": "fresh-removal-login"})
                );
                assert_eq!(request.bearer(), None);
            }),
        ]
    };
    steps.extend([
        Step::new("POST", "/v1/machine/step-up/start", Value::Null).reply_with(move |request| {
            exactly(request.body(), &["method", "ed25519_pubkey_hex", "operation", "target", "mutation_body", "handoff_mode"]);
            assert!(request.bearer() == Some("fresh.human.jwt"));
            assert_eq!(request.body()["method"], method);
            assert_eq!(request.body()["operation"], "machine_revoke_other");
            assert_eq!(request.body()["target"], json!({"account": ACCOUNT, "key_id": OTHER_KEY_ID}));
            assert_eq!(request.body()["mutation_body"], json!({}));
            assert_eq!(request.body()["handoff_mode"], "paste");
            let public = request.body()["ed25519_pubkey_hex"].as_str().unwrap();
            assert_ne!(public, COMPUTER_PUBLIC, "step-up uses an ephemeral key, not the vault key");
            started.lock().unwrap()["public"] = json!(public);
            let open_token = machine::random_secret();
            json!({
                "flow_id": CHALLENGE_ID, "open_token": open_token,
                "approval_url": format!("http://{}/v1/machine/enroll?flow_id={CHALLENGE_ID}&open_token={open_token}", request.header("host").unwrap()),
                "comparison_phrase": "1234-abcd-5678", "paste_user_code": "ABCD-EFGH",
                "expires_at_ms": machine::now_ms() + 300_000,
            })
        }),
        Step::new("POST", "/v1/machine/complete/challenge", Value::Null).reply_with(move |request| {
            assert!(request.body() == &json!({"flow_id": CHALLENGE_ID, "completion_code": NONCE}));
            assert_eq!(request.bearer(), None);
            let mut ceremony = challenged.lock().unwrap();
            let public = ceremony["public"].as_str().unwrap();
            let payload = json!({
                "v": 1, "kid": "test", "purpose": "machine_complete", "account": ACCOUNT,
                "key_fingerprint": hex(&Sha256::digest(unhex32(public))), "nonce": NONCE,
                "issued_at_ms": 1800000000000u64, "expires_at_ms": 1800000300000u64,
                "flow_id": CHALLENGE_ID, "completion_code_hash": hex(&Sha256::digest([0; 32])),
                 "signed_in_as": match method {
                    "passkey" => json!({"email": null, "github_login": null, "method": "passkey"}),
                    "google" => json!({"email": "vector@example.com", "github_login": null, "method": "google"}),
                    _ => json!({"email": null, "github_login": "Vector-Owner", "method": "github"}),
                 },
            });
            let sealed = format!("{}.{NONCE}", URL_SAFE_NO_PAD.encode(payload.to_string()));
            ceremony["challenge"] = json!(sealed);
            json!({"challenge": sealed, "expires_at_ms": 1800000300000u64})
        }),
        Step::new("POST", "/v1/machine/complete", json!({"jwt": "stepup.human.jwt", "attestation": issued}))
            .expect(move |request| {
                exactly(request.body(), &["flow_id", "completion_code", "challenge", "sig_hex"]);
                assert_eq!(request.bearer(), None);
                assert_eq!(request.body()["flow_id"], CHALLENGE_ID);
                assert!(request.body()["completion_code"] == NONCE);
                let ceremony = completed.lock().unwrap();
                assert!(request.body()["challenge"] == ceremony["challenge"]);
                let public = ceremony["public"].as_str().unwrap();
                let transcript = format!("cortexkit-machine-complete|v1|account.cortexkit.io|{ACCOUNT}|{CHALLENGE_ID}|{}|{}|{}",
                    hex(&Sha256::digest(unhex32(public))), hex(&Sha256::digest([0; 32])), ceremony["challenge"].as_str().unwrap());
                verify(transcript.into_bytes(), request.body()["sig_hex"].as_str().unwrap(), public);
            }),
        Step::new("DELETE", format!("/v1/machine/keys/{OTHER_KEY_ID}"), reply).status(status)
            .expect(move |request| {
                assert!(request.bearer() == Some("fresh.human.jwt"));
                assert!(request.header("ck-step-up") == Some(attestation.as_str()));
                assert!(request.raw_body.is_empty());
            }),
    ]);
    steps
}

fn run_protected_removal(
    server: &StandIn,
    args: &[&str],
    input: &str,
    terminal: bool,
) -> std::process::Output {
    run_removal_with_stdout(server, args, input, terminal, std::process::Stdio::piped())
}

fn run_removal_with_stdout(
    server: &StandIn,
    args: &[&str],
    input: &str,
    terminal: bool,
    stdout: std::process::Stdio,
) -> std::process::Output {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
    if terminal {
        command.env("CK_ACCOUNT_TEST_ASSUME_TTY", "1");
    } else {
        command.env_remove("CK_ACCOUNT_TEST_ASSUME_TTY");
    }
    let mut child = command
        .args([
            "--base-url",
            &server.base,
            "--relay-base-url",
            &server.base,
            "--no-browser",
            "--paste",
            "devices",
            "remove",
        ])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(stdout)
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

const ONLY_THE_ACCOUNT_KEY: &str = "This removes this computer's account key. Connected Devices stays signed in here; to remove that, too, run `ck callosum devices remove this-computer`.";

/// The person reads it before anything is signed, and again once the removal is on its way.
#[test]
fn removing_this_computer_says_twice_that_connected_devices_stays() {
    let _home = StateHome::with_machine();
    let challenge = self_challenge();
    for refused in [false, true] {
        let mut steps = token_steps();
        steps.push(keys_step(json!([])));
        let asked = Step::new(
            "POST",
            "/v1/machine/removals/self/challenge",
            challenge.clone(),
        );
        steps.push(asked);
        let signed = Step::new(
            "POST",
            "/v1/machine/removals/self",
            json!({"removal": reply_removal(&challenge, "retiring")}),
        );
        steps.push(if refused {
            signed.refusal(503, "approval_unavailable")
        } else {
            signed
        });
        let server = StandIn::new(steps);
        let output = run_protected_removal(&server, &[KEY_ID], "", false);
        server.finish();
        let text = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.success(), !refused, "{output:?}");
        let before =
            format!("Removing this computer from account {ACCOUNT}.\n{ONLY_THE_ACCOUNT_KEY}\n");
        assert!(text.starts_with(&before), "{text}");
        let after = format!(
            "This computer's account key is removed.\nThis decision is final. Your other devices are still being told.\n{ONLY_THE_ACCOUNT_KEY}\n"
        );
        assert_eq!(text.ends_with(&after), !refused, "{text}");
        assert_eq!(
            text.matches(ONLY_THE_ACCOUNT_KEY).count(),
            if refused { 1 } else { 2 },
            "{text}"
        );
    }
}

/// An exact ID asks nothing in a script, so the person reads it before anything is signed. A list that can't
/// be read doesn't stop the removal.
#[test]
fn an_exact_id_in_a_script_says_that_this_is_the_last_computer_and_asks_nothing() {
    const LAST: &str = "It is the last computer in your account.\n";
    let _home = StateHome::with_machine();
    let challenge = self_challenge();
    let own = || live_key(KEY_ID, "Local computer", None);
    let other = |gone: bool| {
        let mut key = live_key(OTHER_KEY_ID, "Work laptop", None);
        if gone {
            key["revoked_at_ms"] = json!(1);
        }
        key
    };
    for target in [KEY_ID, COMPUTER_PUBLIC, "this-computer"] {
        for (answered, gone) in [(true, true), (true, false), (false, true)] {
            // Without the list, nobody knows which computer the word means.
            if target == "this-computer" && !answered {
                continue;
            }
            let last = answered && gone;
            let rows = json!([own(), other(gone)]);
            let mut list = if target == "this-computer" {
                linked_keys_step(rows)
            } else {
                keys_step(rows)
            };
            if !answered {
                list = list.refusal(503, "unavailable");
            }
            let mut steps = token_steps();
            steps.push(list);
            steps.push(Step::new(
                "POST",
                "/v1/machine/removals/self/challenge",
                challenge.clone(),
            ));
            steps.push(
                Step::new("POST", "/v1/machine/removals/self", Value::Null)
                    .refusal(503, "approval_unavailable"),
            );
            let server = StandIn::new(steps);
            let output = run_protected_removal(&server, &[target], "", false);
            server.finish();
            let text = String::from_utf8_lossy(&output.stdout);
            let expected = format!(
                "Removing this computer from account {ACCOUNT}.\n{}{ONLY_THE_ACCOUNT_KEY}\n",
                if last { LAST } else { "" }
            );
            assert_eq!(text, expected, "{target}: {output:?}");
        }
    }
}

/// The other computers can depend on a connection that this one made, and nobody can ask them.
#[test]
fn removing_the_computer_that_made_the_connection_itself_says_what_the_others_can_do() {
    let home = StateHome::with_machine();
    let challenge = self_challenge();
    for (current, expected) in [
        (
            json!("credential_1"),
            "If your other computers got GitHub events through this one, run `ck account relay connect github` on one of them to get them again.\n",
        ),
        (Value::Null, ""),
    ] {
        let journal = json!({"sources": {"github": {"current": current, "ids": ["credential_1"]}}});
        cortexkit_account_cli::secret_file::write_secret_atomic(
            &home.machine_path().with_file_name("relay.json"),
            journal.to_string().as_bytes(),
        )
        .unwrap();
        let mut steps = token_steps();
        steps.push(keys_step(json!([])));
        steps.push(Step::new(
            "POST",
            "/v1/machine/removals/self/challenge",
            challenge.clone(),
        ));
        steps.push(Step::new(
            "POST",
            "/v1/machine/removals/self",
            json!({"removal": reply_removal(&challenge, "retiring")}),
        ));
        let server = StandIn::new(steps);
        let output = run_protected_removal(&server, &[KEY_ID], "", false);
        server.finish();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.ends_with(&format!("{ONLY_THE_ACCOUNT_KEY}\n{expected}")),
            "{text}"
        );
    }
}

/// The other computer with this name can be gone already. The name then means the computer that
/// the person is using, and nothing is signed before they agree.
#[tokio::test]
async fn a_name_that_means_this_computer_removes_nothing_without_a_yes() {
    let gone = {
        let mut key = live_key(OTHER_KEY_ID, "Local computer", None);
        key["revoked_at_ms"] = json!(1);
        key
    };
    let list = |last: bool| {
        let mut keys = vec![live_key(KEY_ID, "Local computer", None), gone.clone()];
        if !last {
            keys.push(live_key(ENROLLMENT_ID, "Work laptop", None));
        }
        linked_keys_step(json!(keys))
    };
    for last in [true, false] {
        let home = StateHome::with_machine();
        for answer in ["", "n", "Local computer"] {
            let mut steps = token_steps();
            steps.push(list(last));
            let server = StandIn::new(steps);
            let client = server.client();
            let terminal = Scripted::new(&[answer]);
            let error = devices(&server, &client)
                .remove("Local computer", None, &terminal)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("Nothing was removed."), "{error}");
            let asked = terminal.asked.lock().unwrap().join("");
            assert!(
                asked.contains("\"Local computer\" is this very computer"),
                "{asked}"
            );
            assert_eq!(asked.contains("the last computer in your account"), last);
            assert_eq!(server.requests().len(), 3);
            reply_nothing_signed(&home, "cortexkit-machine-removal-authorize|", &server);
            server.finish();
        }

        let mut steps = token_steps();
        steps.push(list(last));
        let server = StandIn::new(steps);
        let output = run_protected_removal(&server, &["Local computer"], "y\n", false);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("run `ck account devices remove this-computer`"),
            "{error}"
        );
        assert_eq!(error.contains("the last one in your account"), last);
        assert_eq!(server.requests().len(), 3);
        reply_nothing_signed(&home, "cortexkit-machine-removal-authorize|", &server);
        server.finish();
    }
}

#[test]
fn removing_another_device_uses_fresh_human_sign_in_and_exact_target_step_up() {
    let _home = StateHome::with_machine();
    let mut steps = token_steps();
    steps.push(linked_keys_step(json!([])).refusal(404, "not_found"));
    steps.push(keys_step(json!([])).refusal(404, "not_found"));
    steps.push(account_methods_step(json!([])).refusal(404, "not_found"));
    steps.extend(protected_removal_steps(
        json!({"status": "pending", "removal": machine_removal("pending")}),
        200,
        "github",
    ));
    let server = StandIn::new(steps);
    let output = run_protected_removal(
        &server,
        &[OTHER_KEY_ID, "--method", "github"],
        &format!("{NONCE}\n"),
        false,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("The removal is pending. It has not happened yet."),
        "{text}"
    );
    assert!(!text.contains(ONLY_THE_ACCOUNT_KEY), "{text}");
    assert!(text.contains("`ck callosum devices remove`"), "{text}");
    assert!(!text.contains("fresh.human.jwt"));
    assert!(!text.contains("stepup.human.jwt"));
    assert_eq!(server.requests().len(), 11);
    server.finish();
}

#[test]
fn removing_another_device_never_falls_back_after_a_protected_delete_refusal() {
    let _home = StateHome::with_machine();
    let mut steps = token_steps();
    steps.extend([linked_keys_step(json!([])), account_methods_step(json!([]))]);
    steps.extend(protected_removal_steps(
        message_refusal("device_approval_required"),
        403,
        "github",
    ));
    let server = StandIn::new(steps);
    let output = run_protected_removal(
        &server,
        &[OTHER_KEY_ID, "--method", "github"],
        &format!("{NONCE}\n"),
        false,
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("device_approval_required"));
    assert_eq!(
        server.requests().len(),
        10,
        "a refusal must not retry with any other credential"
    );
    server.finish();
}

#[test]
fn removing_by_name_with_passkey_uses_passkey_for_both_sign_ins() {
    remove_by_name_with_passkey(
        json!({"status": "retiring", "removal": machine_removal("retiring")}),
        "Work laptop is removed from your account.\nThis decision is final. Your other devices are still being told.",
    );
}

#[test]
fn a_finished_removal_says_that_the_computer_is_removed() {
    remove_by_name_with_passkey(
        json!({"revoked": true, "relay_propagation": "pending"}),
        "Work laptop is removed from your account.",
    );
}

/// The steps of one look at the live credentials for the events of `source`: each entry of
/// `parents` is the key of the computer that made one. Without an answer it is a refusal.
fn relay_look_steps(source: &str, parents: Option<&[&str]>) -> Vec<Step> {
    let credentials: Vec<Value> = parents
        .unwrap_or_default()
        .iter()
        .enumerate()
        .map(|(index, parent)| {
            json!({
                "id": format!("credential_{index}"), "created_at": "2026-10-08T21:00:00.000Z",
                "parent_key_id": parent, "request_id": null,
            })
        })
        .collect();
    let look = Step::new(
        "GET",
        format!("/v1/relay/{source}/status"),
        json!({
            "source": source, "credentials": credentials, "installations": [],
            "consumer": {"connected": true, "connected_at": null, "last_close": null},
        }),
    )
    .expect(|request| assert_eq!(request.bearer(), Some("relay.worker.jwt")));
    vec![
        Step::new(
            "POST",
            "/v1/machine/token/challenge",
            relay_token_challenge(),
        )
        .expect(|request| assert_eq!(request.body()["aud"], "cortexkit-webhook-relay")),
        Step::new(
            "POST",
            "/v1/machine/token",
            json!({"jwt": "relay.worker.jwt"}),
        ),
        if parents.is_some() {
            look
        } else {
            look.refusal(503, "consent_unavailable")
        },
    ]
}

/// The vault gives one connection to all computers, and it ends with the computer that made it.
#[test]
fn removing_the_computer_that_made_the_connection_names_the_way_back() {
    const GITHUB: &str = "GitHub events came through that computer's connection. To get them again, run `ck account relay connect github` on this computer.\n";
    // The relay has heard of the removal already, and doesn't say whose credential the last was.
    const ENDED: &str = "GitHub events don't reach this computer any more. To get them again, run `ck account relay connect github` on this computer.\n";
    const APPS: &str = "GitHub Apps events came through that computer's connection. To get them again, run `ck account relay connect github-apps` on this computer.\n";
    for (saved, look, expected) in [
        // The removed computer's own credential can still be listed for a moment.
        (
            &["relay:github"][..],
            Some(("github", Some(&[OTHER_KEY_ID][..]))),
            GITHUB,
        ),
        (
            &["relay:github"][..],
            Some(("github", Some(&[] as &[&str]))),
            ENDED,
        ),
        (
            &["relay:github-apps"][..],
            Some(("github-apps", Some(&[OTHER_KEY_ID][..]))),
            APPS,
        ),
        // The credential of this computer is left.
        (
            &["relay:github"][..],
            Some(("github", Some(&[OTHER_KEY_ID, KEY_ID][..]))),
            "",
        ),
        // The look fails, or there is nothing in the vault to look for.
        (&["relay:github"][..], Some(("github", None)), ""),
        (&["signing:another-entry"][..], None, ""),
    ] {
        let home = StateHome::with_machine();
        home.vault_holds(saved);
        let mut steps = token_steps();
        steps.push(linked_keys_step(json!([live_key(
            OTHER_KEY_ID,
            "Work laptop",
            None
        )])));
        steps.push(account_methods_step(json!([])));
        steps.extend(protected_removal_steps(
            json!({"revoked": true, "relay_propagation": "pending"}),
            200,
            "github",
        ));
        if let Some((source, parents)) = look {
            steps.extend(relay_look_steps(source, parents));
        }
        let server = StandIn::new(steps);
        let output = run_protected_removal(
            &server,
            &[OTHER_KEY_ID, "--method", "github"],
            &format!("{NONCE}\n"),
            false,
        );
        server.finish();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8_lossy(&output.stdout);
        let (_, after) = text
            .split_once("If no other computer uses the backup, the removed one keeps its access until you recover the backup with your recovery key on another computer.\n")
            .unwrap();
        assert_eq!(after, expected, "{text}");
    }
}

/// Somebody else removed it first, or the reply to an earlier try got lost.
#[test]
fn removing_a_computer_that_is_gone_already_says_so() {
    let removed = |key_id: &str| {
        let mut key = live_key(key_id, "Work laptop", None);
        key["revoked_at_ms"] = json!(1_800_000_000_000u64);
        key
    };
    let run = |steps: Vec<Step>| {
        let _home = StateHome::with_machine();
        let server = StandIn::new(steps);
        let input = format!("{NONCE}\n");
        let output = run_protected_removal(
            &server,
            &[OTHER_KEY_ID, "--method", "github"],
            &input,
            false,
        );
        server.finish();
        output
    };
    let refused = |list_after: Step| {
        let mut steps = token_steps();
        steps.push(linked_keys_step(json!([live_key(
            OTHER_KEY_ID,
            "Work laptop",
            None
        )])));
        steps.push(account_methods_step(json!([])));
        steps.extend(protected_removal_steps(
            message_refusal("machine_revoked"),
            401,
            "github",
        ));
        steps.push(list_after);
        run(steps)
    };
    let known = {
        let mut steps = token_steps();
        steps.push(linked_keys_step(json!([removed(OTHER_KEY_ID)])));
        run(steps)
    };
    for output in [
        known,
        refused(keys_step(json!([]))),
        refused(keys_step(json!([removed(OTHER_KEY_ID)]))),
    ] {
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{error}");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(
            text.contains(" was already removed from your account.\nAnother entry of that computer may still be there. Check with `ck callosum devices list`."),
            "{text}"
        );
    }
    // The computer is still there, or nobody can tell: then the refusal stands.
    for list in [
        keys_step(json!([live_key(OTHER_KEY_ID, "Work laptop", None)])),
        keys_step(json!([])).refusal(503, "unavailable"),
    ] {
        let output = refused(list);
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("machine_revoked"), "{error}");
    }
}

fn remove_by_name_with_passkey(reply: Value, expected: &str) {
    let _home = StateHome::with_machine();
    let mut steps = token_steps();
    steps.push(linked_keys_step(json!([live_key(
        OTHER_KEY_ID,
        "Work laptop",
        None
    )])));
    steps.push(account_methods_step(json!([
        {"kind": "later_method", "label": "Later", "extra": true},
        {"kind": "passkey", "label": "Passkey"},
    ])));
    steps.extend(protected_removal_steps(reply, 200, "passkey"));
    let server = StandIn::new(steps);
    let output = run_protected_removal(
        &server,
        &["Work laptop"],
        &format!("12345678\n{NONCE}\n"),
        false,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.starts_with(&format!(
            "Removing Work laptop ({OTHER_KEY_ID}).\nSign in with your passkey to confirm.\n"
        )),
        "{text}"
    );
    assert!(text.contains(expected), "{text}");
    assert!(!text.contains("this computer's authority"), "{text}");
    server.finish();
}

fn several_account_methods() -> Step {
    account_methods_step(json!([
        {"kind": "passkey", "label": "Passkey"},
        {"kind": "email", "label": "Email"},
        {"kind": "google", "label": "Google"},
        {"kind": "later_method", "label": "Later"},
        {"kind": "passkey", "label": "Another passkey"},
    ]))
}

#[cfg(feature = "test-seam")]
#[test]
fn removing_another_computer_cancelled_at_method_prompt_starts_no_step_up() {
    let _home = StateHome::with_machine();
    let mut steps = token_steps();
    steps.extend([linked_keys_step(json!([])), several_account_methods()]);
    let server = StandIn::new(steps);
    let output = run_protected_removal(&server, &[OTHER_KEY_ID], "9\n\n", true);
    assert!(!output.status.success());
    let requests = server.requests();
    assert!(
        !requests
            .iter()
            .any(|request| request.path == "/v1/machine/step-up/start"),
        "cancelling must not start a step-up"
    );
    assert_eq!(
        requests.len(),
        4,
        "cancelling must not start a sign-in or step-up"
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Sign in with:\n  1. Google\n  2. Passkey\nSelect 1-2, or press Enter to cancel: Please type a number from 1 to 2.\nSelect 1-2, or press Enter to cancel: "), "{text}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("no new sign-in was started"));
    server.finish();
}

#[test]
fn removing_another_computer_picks_an_account_method_without_a_terminal() {
    let _home = StateHome::with_machine();
    for (methods, expected) in [
        (several_account_methods(), "google"),
        (
            account_methods_step(json!([])).refusal(404, "not_found"),
            "github",
        ),
    ] {
        let mut steps = token_steps();
        steps.extend([linked_keys_step(json!([])), methods]);
        steps.extend(protected_removal_steps(
            json!({"status": "pending", "removal": machine_removal("pending")}),
            200,
            expected,
        ));
        let server = StandIn::new(steps);
        let output = run_protected_removal(&server, &[OTHER_KEY_ID], &format!("{NONCE}\n"), false);
        assert!(output.status.success(), "{output:?}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("Select 1-"));
        server.finish();
    }
}

/// The service accepts an email code for the first sign-in but not for the confirmation after
/// it, so no code is sent and email is not offered.
#[cfg(feature = "test-seam")]
#[test]
fn an_email_code_cannot_confirm_a_legacy_removal() {
    let _home = StateHome::with_machine();
    let only_email = account_methods_step(json!([{"kind": "email", "label": "me@example.com"}]));
    let unknown = account_methods_step(json!([])).refusal(404, "not_found");
    for (args, methods, fragment) in [
        (
            &[OTHER_KEY_ID, "--method", "email"][..],
            account_methods_step(json!([{"kind": "email", "label": "Email"}])),
            "An email code can't confirm this change.",
        ),
        (
            &[OTHER_KEY_ID][..],
            only_email,
            "Add GitHub, Google or Apple with `ck account link`",
        ),
        (
            &[OTHER_KEY_ID][..],
            unknown,
            "  4. Passkey\nSelect 1-4, or press Enter to cancel: ",
        ),
    ] {
        let mut steps = token_steps();
        steps.push(linked_keys_step(json!([])));
        steps.push(methods);
        let expected = steps.len();
        let server = StandIn::new(steps);
        let output = run_protected_removal(&server, args, "\n", true);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(text.contains(fragment), "{text}");
        assert_eq!(server.requests().len(), expected, "no sign-in was started");
        server.finish();
    }
}

#[test]
fn removing_by_name_rejects_shared_or_unknown_names_before_sign_in() {
    let _home = StateHome::with_machine();
    for target in ["Work laptop", "Gone computer", "Unknown computer"] {
        let mut steps = token_steps();
        let mut gone = live_key(ENROLLMENT_ID, "Gone computer", None);
        gone["revoked_at_ms"] = json!(1);
        steps.push(linked_keys_step(json!([
            live_key(KEY_ID, "Work laptop", None),
            live_key(OTHER_KEY_ID, "Work laptop", None),
            gone
        ])));
        let server = StandIn::new(steps);
        let output = run_protected_removal(&server, &[target], "", false);
        assert!(!output.status.success(), "{output:?}");
        let text = String::from_utf8_lossy(&output.stderr);
        if target == "Work laptop" {
            assert!(
                text.contains("More than one computer has that name."),
                "{text}"
            );
            for id in [KEY_ID, OTHER_KEY_ID] {
                assert!(
                    text.contains(&format!("Work laptop ({id}) — added ")),
                    "{text}"
                );
            }
        } else {
            assert!(
                text.contains("ck account devices list")
                    && text.contains("ck callosum devices remove"),
                "{text}"
            );
        }
        assert_eq!(server.requests().len(), 3);
        server.finish();
    }
}

/// The service says how long to wait. A person reads it once, and an app's JSON reply comes
/// without any other output.
#[test]
fn a_person_is_told_the_pause_that_a_rate_limit_asks_for() {
    const PAUSE: &str = "The service asks you to wait 37 seconds before you try again.";
    let _home = StateHome::with_machine();
    for (args, told) in [
        (&["devices", "list"][..], 1),
        (&["status"][..], 1),
        (&["status", "--json"][..], 0),
    ] {
        let server = StandIn::new(vec![token_steps()
            .remove(0)
            .refusal(429, "rate_limited")
            .header("Retry-After", "37")]);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(["--base-url", &server.base])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stdout.matches(PAUSE).count() + stderr.matches(PAUSE).count(),
            told,
            "{args:?}: {output:?}"
        );
        if told == 0 {
            assert!(stderr.is_empty(), "{stderr}");
            let report: Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(report["error"]["code"], "rate_limited");
            assert!(report.get("pause").is_none());
        }
        server.finish();
    }
}

/// Only a list that was read can say that a name doesn't exist in it.
#[test]
fn removing_by_name_tells_a_failed_lookup_from_an_unknown_name() {
    let _home = StateHome::with_machine();
    let challenge = |step: fn(Step) -> Step| vec![step(token_steps().remove(0))];
    let list = |step: fn(Step) -> Step| {
        let mut steps = token_steps();
        steps.push(step(linked_keys_step(json!([]))));
        steps
    };
    let unavailable = |step: Step| step.refusal(503, "account_check_unavailable");
    let deleted = |step: Step| step.refusal(403, "account_deleted");
    const NOT_FOUND: &str = "Computer not found.";
    const NOT_LOOKED_UP: &str = "The computer was not looked up";
    const DELETED: &str = "This account no longer exists.";
    let removed = |step: Step| step.refusal(401, "machine_revoked");
    let waits = |step: Step| step.refusal(403, "device_pending");
    const OWN: &str = "this-computer";
    for (steps, target, code, text) in [
        (list(|step| step), "Work laptop", 1, NOT_FOUND),
        (challenge(unavailable), "Work laptop", 1, NOT_LOOKED_UP),
        (list(unavailable), "Work laptop", 1, NOT_LOOKED_UP),
        (list(Step::disconnect), "Work laptop", 1, NOT_LOOKED_UP),
        (challenge(deleted), "Work laptop", 5, DELETED),
        (list(deleted), "Work laptop", 5, DELETED),
        (list(deleted), OTHER_KEY_ID, 5, DELETED),
        // Another computer can have this very name, so nothing is removed without the list, also
        // if the account answers again right afterwards.
        (challenge(unavailable), OWN, 1, NOT_LOOKED_UP),
        (challenge(Step::disconnect), OWN, 1, NOT_LOOKED_UP),
        (list(unavailable), OWN, 1, NOT_LOOKED_UP),
        // These answers are about this computer's own key.
        (challenge(removed), OWN, 1, "machine_revoked"),
        (challenge(waits), OWN, 1, "is waiting for approval"),
        (challenge(deleted), OWN, 5, DELETED),
    ] {
        let requests = steps.len();
        let server = StandIn::new(steps);
        let output = run_protected_removal(&server, &[target], "", false);
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{error}");
        assert!(error.contains(text), "{error}");
        assert_eq!(error.contains(NOT_FOUND), text == NOT_FOUND, "{error}");
        assert_eq!(server.requests().len(), requests, "no sign-in may start");
        server.finish();
    }
}

/// Discovery must honor terminal refusals before asking how the person will sign in.
#[test]
fn a_deleted_account_ends_a_removal_before_the_method_question() {
    let _home = StateHome::with_machine();
    let mut steps = token_steps();
    steps.extend([
        linked_keys_step(json!([])),
        account_methods_step(json!([])).refusal(403, "account_deleted"),
    ]);
    let server = StandIn::new(steps);
    let output = run_protected_removal(&server, &[OTHER_KEY_ID], "", false);
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    server.finish();
}

#[test]
fn remove_help_explains_email_and_the_last_approver_question() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["devices", "remove", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(text.contains("If none of your other devices can approve a new one, `this-computer` and its key ID ask first, too, and without a terminal they are refused."), "{text}");
    assert!(text.contains("Use this sign-in method to confirm: github, google, apple or passkey. Email also works if the account service can remove a computer with one sign-in. Otherwise, choose from your account's methods."), "{text}");
}

#[test]
fn devices_list_ends_when_the_computer_list_says_that_the_account_is_deleted() {
    let _home = StateHome::with_machine();
    let mut steps = token_steps();
    steps.extend(reply_roster(vec![], vec![]));
    steps.extend([
        Step::new(
            "GET",
            "/v1/machine/merges",
            json!({"merges": [], "cursor": null}),
        ),
        linked_keys_step(json!([])).refusal(403, "account_deleted"),
    ]);
    let server = StandIn::new(steps);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["--base-url", &server.base, "devices", "list"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    server.finish();
}

#[tokio::test]
async fn the_keys_union_decodes_all_three_shapes_and_refuses_a_number_or_extra_member() {
    let pending = machine_enrollment(ENROLLMENT_ID, &public_key(SEED), "pending");
    let chained = json!({
        "status": "pending",
        "enrollment": pending,
        "enrollment_token": "opaque",
        "retry_after_s": 60
    });
    assert!(matches!(
        KeyResult::decode(chained.clone()).unwrap(),
        KeyResult::Pending(_)
    ));
    let active = json!({
        "status": "active",
        "enrollment_id": ENROLLMENT_ID,
        "key_id": KEY_ID,
        "created_at_ms": 1800000000000u64
    });
    assert!(matches!(
        KeyResult::decode(active.clone()).unwrap(),
        KeyResult::Active(_)
    ));
    let cancelled = json!({
        "status": "cancelled",
        "enrollment": machine_enrollment(ENROLLMENT_ID, &public_key(SEED), "cancelled")
    });
    assert!(matches!(
        KeyResult::decode(cancelled).unwrap(),
        KeyResult::Cancelled(_)
    ));
    // A JSON number where section 14 wants a decimal string is refused.
    let mut numeric = chained;
    numeric["enrollment"]["created_at_ms"] = json!(1800000000000u64);
    assert!(KeyResult::decode(numeric).is_err());
    // A JSON number for retry_after_s is refused too: only a small integer is allowed.
    let mut bad_retry = json!({
        "status": "pending",
        "enrollment": machine_enrollment(ENROLLMENT_ID, &public_key(SEED), "pending"),
        "enrollment_token": "opaque",
        "retry_after_s": "60"
    });
    bad_retry["retry_after_s"] = json!("60");
    assert!(KeyResult::decode(bad_retry).is_err());
    // An unknown member is never accepted.
    let mut extra = active;
    extra["device_token"] = json!("nope");
    assert!(KeyResult::decode(extra).is_err());
}

/// An account that does not enforce device approval commits the key and answers with no
/// `status` and no `enrollment_id`. That reply is an active result, not a malformed one,
/// and nothing may be made up to fill the missing enrollment.
#[test]
fn an_account_without_device_approval_answers_an_active_key_without_a_status() {
    let result = KeyResult::decode(json!({"key_id": KEY_ID, "created_at_ms": 1805000000000u64}))
        .expect("the status-less reply is an active key");
    match result {
        KeyResult::Active(active) => {
            assert_eq!(active.key_id, KEY_ID);
            assert_eq!(active.enrollment_id, None);
            assert_eq!(active.created_at_ms, 1805000000000);
        }
        other => panic!("expected an active key, got {other:?}"),
    }
    // The closed shape still holds: a member outside it, a bad key id and a timestamp
    // that is not a JSON number are all refused.
    assert!(
        KeyResult::decode(json!({ "key_id": KEY_ID, "created_at_ms": 1, "status": null })).is_err()
    );
    assert!(KeyResult::decode(json!({ "key_id": "not-a-ulid", "created_at_ms": 1 })).is_err());
    assert!(KeyResult::decode(json!({ "key_id": KEY_ID, "created_at_ms": "1" })).is_err());
    assert!(
        KeyResult::decode(json!({ "key_id": KEY_ID, "created_at_ms": 1, "pending": true }))
            .is_err()
    );
}

#[tokio::test]
async fn pending_login_collects_on_approval_and_deletes_the_token() {
    let home = StateHome::without_machine();
    cortexkit_account_cli::enrollment_state::save(
        &home.enrollment_path(),
        &pending_state("enroll.token.value", None),
    )
    .unwrap();
    let mut state = Machine {
        account: ACCOUNT.into(),
        key_id: None,
        public_key_hex: COMPUTER_PUBLIC.into(),
        label: "Vector workstation".into(),
        vault_key_id: Some("signing:ck-account-machine:1".into()),
        enrollment_jti: None,
        signin_method: None,
    };
    state.save(&home.machine_path()).unwrap();
    let server = StandIn::new(vec![
        Step::new(
            "GET",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
            json!({"enrollment": machine_enrollment(ENROLLMENT_ID, &public_key(SEED), "active"), "retry_after_s": 60}),
        )
        .expect(|request| assert_eq!(request.bearer(), Some("enroll.token.value"))),
        Step::new(
            "POST",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}/proof/challenge"),
            possession("collect"),
        )
        .expect(|request| {
            exactly(request.body(), &["purpose"]);
            assert_eq!(request.body()["purpose"], "collect");
        }),
        Step::new(
            "POST",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}/collect"),
            json!({"status": "active", "enrollment_id": ENROLLMENT_ID, "key_id": KEY_ID, "created_at_ms": 1800000000000u64}),
        )
        .expect(|request| {
            exactly(request.body(), &["challenge_id", "sig_hex"]);
            let expected = format!(
                "cortexkit-machine-collect|v1|account.cortexkit.io|{ACCOUNT}|0|{ENROLLMENT_ID}|1|1|2|{}|{CHALLENGE_ID}|{NONCE}|{EXPIRES}",
                fingerprint(&public_key(SEED))
            );
            verify(
                expected.into_bytes(),
                request.body()["sig_hex"].as_str().unwrap(),
                &public_key(SEED),
            );
        }),
    ]);
    bind_pending(&home, &server.client());
    state
        .wait_for_approval(
            &server.client(),
            &TestSigner,
            &home.enrollment_path(),
            &Scripted::new(&[]),
        )
        .await
        .unwrap();
    assert_eq!(state.key_id.as_deref(), Some(KEY_ID));
    assert!(
        !home.enrollment_path().exists(),
        "the enrollment token is deleted on collect"
    );
    let saved = fs::read_to_string(home.machine_path()).unwrap();
    assert!(!saved.contains("enroll.token.value"));
    server.finish();
}

#[tokio::test]
async fn deleted_account_stops_enrollment_reads_and_collect() {
    use cortexkit_account_cli::deletion::TerminalRefusal;
    for collect in [false, true] {
        let home = StateHome::without_machine();
        cortexkit_account_cli::enrollment_state::save(
            &home.enrollment_path(),
            &pending_state("enroll.token.value", None),
        )
        .unwrap();
        let mut state = Machine {
            account: ACCOUNT.into(),
            key_id: None,
            public_key_hex: COMPUTER_PUBLIC.into(),
            label: "Vector workstation".into(),
            vault_key_id: Some("signing:ck-account-machine:1".into()),
            enrollment_jti: None,
            signin_method: None,
        };
        state.save(&home.machine_path()).unwrap();
        let status = Step::new(
            "GET",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
            json!({
                "enrollment": machine_enrollment(ENROLLMENT_ID, &public_key(SEED), "active"), "retry_after_s":60,
            }),
        );
        let steps = if collect {
            vec![
                status,
                Step::new(
                    "POST",
                    format!("/v1/machine/enrollments/{ENROLLMENT_ID}/proof/challenge"),
                    possession("collect"),
                ),
                Step::new(
                    "POST",
                    format!("/v1/machine/enrollments/{ENROLLMENT_ID}/collect"),
                    Value::Null,
                )
                .refusal(403, "account_deleted"),
            ]
        } else {
            vec![status.refusal(403, "account_deleted")]
        };
        let server = StandIn::new(steps);
        bind_pending(&home, &server.client());
        let error = state
            .wait_for_approval(
                &server.client(),
                &TestSigner,
                &home.enrollment_path(),
                &Scripted::new(&[]),
            )
            .await
            .unwrap_err();
        assert_eq!(
            TerminalRefusal::from_error(&error),
            Some(TerminalRefusal::Deleted)
        );
        assert!(
            matches!(error, machine::Error::RequestAccountGone(_)),
            "{error}"
        );
        assert_eq!(server.requests().len(), if collect { 3 } else { 1 });
        // Nobody can ever finish the request, so nothing is kept that a later login would take up.
        assert!(!home.enrollment_path().exists());
        server.finish();
    }
}

#[tokio::test]
async fn pending_login_collects_when_the_48_hour_wait_passes() {
    let home = StateHome::without_machine();
    cortexkit_account_cli::enrollment_state::save(
        &home.enrollment_path(),
        &pending_state("wait.token", None),
    )
    .unwrap();
    let mut state = machine_state();
    state.key_id = None;
    state.save(&home.machine_path()).unwrap();
    let terminal = Scripted::new(&[]);
    let deadline = terminal.now_ms() + 60_000;
    let mut pending = machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, "pending");
    pending["activate_after_ms"] = json!(deadline.to_string());
    pending["created_at_ms"] = json!((deadline - 48 * 60 * 60 * 1000).to_string());
    let mut active = pending.clone();
    active["state"] = json!("active");
    active["installation_acknowledged"] = json!(true);
    active["access_ready"] = json!(true);
    let server = StandIn::new(vec![
        Step::new("GET", format!("/v1/machine/enrollments/{ENROLLMENT_ID}"), json!({"enrollment": pending.clone(), "retry_after_s": 5})),
        Step::new("GET", format!("/v1/machine/enrollments/{ENROLLMENT_ID}"), json!({"enrollment": pending, "retry_after_s": 60})),
        Step::new("GET", format!("/v1/machine/enrollments/{ENROLLMENT_ID}"), json!({"enrollment": active, "retry_after_s": 60})),
        Step::new("POST", format!("/v1/machine/enrollments/{ENROLLMENT_ID}/proof/challenge"), possession("collect"))
            .expect(|request| {
                assert_eq!(request.body(), &json!({"purpose": "collect"}));
                assert_eq!(request.bearer(), Some("wait.token"));
            }),
        Step::new("POST", format!("/v1/machine/enrollments/{ENROLLMENT_ID}/collect"), json!({
            "status": "active", "enrollment_id": ENROLLMENT_ID, "key_id": KEY_ID, "created_at_ms": 1800000000000u64,
        })).expect(|request| {
            exactly(request.body(), &["challenge_id", "sig_hex"]);
            assert_eq!(request.bearer(), Some("wait.token"));
            let expected = format!("cortexkit-machine-collect|v1|account.cortexkit.io|{ACCOUNT}|0|{ENROLLMENT_ID}|1|1|2|{}|{CHALLENGE_ID}|{NONCE}|{EXPIRES}", fingerprint(COMPUTER_PUBLIC));
            verify(expected.into_bytes(), request.body()["sig_hex"].as_str().unwrap(), COMPUTER_PUBLIC);
        }),
    ]);
    bind_pending(&home, &server.client());
    state
        .wait_for_approval(
            &server.client(),
            &TestSigner,
            &home.enrollment_path(),
            &terminal,
        )
        .await
        .unwrap();
    assert_eq!(terminal.waited().len(), 2);
    assert!((5..=6).contains(&terminal.waited()[0]));
    assert!((60..=72).contains(&terminal.waited()[1]));
    assert!(terminal.now_ms() >= deadline);
    assert_eq!(state.key_id.as_deref(), Some(KEY_ID));
    assert!(!home.enrollment_path().exists());
    server.finish();
}

#[tokio::test]
async fn pending_login_reports_an_already_ended_request_without_naming_an_actor() {
    let home = StateHome::without_machine();
    cortexkit_account_cli::enrollment_state::save(
        &home.enrollment_path(),
        &pending_state("t", None),
    )
    .unwrap();
    let mut state = Machine {
        account: ACCOUNT.into(),
        key_id: None,
        public_key_hex: COMPUTER_PUBLIC.into(),
        label: "Vector workstation".into(),
        vault_key_id: Some("signing:ck-account-machine:1".into()),
        enrollment_jti: Some(ENROLLMENT_ID.into()),
        signin_method: None,
    };
    state.save(&home.machine_path()).unwrap();
    let server = StandIn::new(vec![Step::new(
        "GET",
        format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
        json!({"enrollment": machine_enrollment(ENROLLMENT_ID, &public_key(SEED), "cancelled"), "retry_after_s": 60}),
    )]);
    bind_pending(&home, &server.client());
    let error = state
        .wait_for_approval(
            &server.client(),
            &TestSigner,
            &home.enrollment_path(),
            &Scripted::new(&[]),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, machine::Error::EnrollmentCancelled),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        "This computer's request has ended without a yes. It can ask again 24 hours after that."
    );
    assert!(!home.enrollment_path().exists());
    assert!(Machine::load(&home.machine_path())
        .unwrap()
        .enrollment_jti
        .is_none());
    server.finish();
}

#[tokio::test]
async fn pending_bearers_are_not_sent_to_another_or_unknown_origin() {
    use cortexkit_account_cli::approval::{ApprovalError, Enrollment};
    let server = StandIn::new(vec![]);
    for origin in [None, Some("https://account.cortexkit.io".to_owned())] {
        let home = StateHome::without_machine();
        let mut state = pending_state("issuer-bound-token", None);
        state.service_origin = origin;
        let mut enrollment = Enrollment::from_stored(state, home.enrollment_path());
        assert!(matches!(
            enrollment.status(&server.client()).await,
            Err(ApprovalError::Machine(machine::Error::Invalid))
        ));
        assert!(matches!(
            enrollment.refresh(&server.client(), &TestSigner).await,
            Err(ApprovalError::Machine(machine::Error::Invalid))
        ));
        assert!(matches!(
            enrollment.collect(&server.client(), &TestSigner).await,
            Err(ApprovalError::Machine(machine::Error::Invalid))
        ));
    }
    server.finish();
}

#[tokio::test]
async fn an_old_active_session_does_not_clear_a_successors_pending_record() {
    let home = StateHome::with_machine();
    let mut successor = pending_state("successor", None);
    successor.ed25519_pubkey_hex = public_key([9; 32]);
    successor.approval_fingerprint = fingerprint(&successor.ed25519_pubkey_hex);
    cortexkit_account_cli::enrollment_state::save(&home.enrollment_path(), &successor).unwrap();
    let mut session = cortexkit_account_cli::devices::Session::load().unwrap();
    let server = StandIn::new(vec![]);
    session
        .reconcile(&server.client(), &Scripted::new(&[]))
        .await
        .unwrap();
    let saved = cortexkit_account_cli::enrollment_state::load(&home.enrollment_path())
        .unwrap()
        .unwrap();
    assert_eq!(saved.ed25519_pubkey_hex, successor.ed25519_pubkey_hex);
    server.finish();
}

/// A pending status keeps waiting, and a token near expiry is refreshed first with the
/// target key's own proof.
#[tokio::test]
async fn pending_login_refreshes_a_near_expiry_token_before_it_reads_status() {
    let home = StateHome::without_machine();
    cortexkit_account_cli::enrollment_state::save(
        &home.enrollment_path(),
        &pending_state("old.token", Some(1_800_000_000_001)),
    )
    .unwrap();
    let mut state = Machine {
        account: ACCOUNT.into(),
        key_id: None,
        public_key_hex: COMPUTER_PUBLIC.into(),
        label: "Vector workstation".into(),
        vault_key_id: Some("signing:ck-account-machine:1".into()),
        enrollment_jti: None,
        signin_method: None,
    };
    state.save(&home.machine_path()).unwrap();
    let server = StandIn::new(vec![
        Step::new(
            "POST",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}/proof/challenge"),
            possession("refresh"),
        )
        .expect(|request| {
            assert_eq!(request.body()["purpose"], "refresh");
            assert_eq!(request.bearer(), Some("old.token"));
        }),
        Step::new(
            "POST",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}/refresh"),
            json!({"enrollment_token": "fresh.token", "expires_at_ms": "1900000000000"}),
        )
        .expect(|request| {
            exactly(request.body(), &["challenge_id", "sig_hex"]);
            let expected = format!(
                "cortexkit-machine-refresh|v1|account.cortexkit.io|{ACCOUNT}|0|{ENROLLMENT_ID}|1|1|2|{}|{CHALLENGE_ID}|{NONCE}|{EXPIRES}",
                fingerprint(&public_key(SEED))
            );
            verify(
                expected.into_bytes(),
                request.body()["sig_hex"].as_str().unwrap(),
                &public_key(SEED),
            );
        }),
        // The refreshed token is used for the status read that follows.
        Step::new(
            "GET",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
            json!({"enrollment": machine_enrollment(ENROLLMENT_ID, &public_key(SEED), "cancelled"), "retry_after_s": 60}),
        )
        .expect(|request| assert_eq!(request.bearer(), Some("fresh.token"))),
    ]);
    bind_pending(&home, &server.client());
    let error = state
        .wait_for_approval(
            &server.client(),
            &TestSigner,
            &home.enrollment_path(),
            &Scripted::new(&[]),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, machine::Error::EnrollmentCancelled));
    server.finish();
}

// Only a test build has the clock that this sets.
#[cfg(feature = "test-seam")]
#[test]
fn quiet_finish_refreshes_then_collects_a_machine_only_request() {
    let home = StateHome::without_machine();
    let mut machine = machine_state();
    machine.key_id = None;
    machine.save(&home.machine_path()).unwrap();
    cortexkit_account_cli::enrollment_state::save(
        &home.enrollment_path(),
        &pending_state("old.token", Some(1)),
    )
    .unwrap();

    let route = format!("/v1/machine/enrollments/{ENROLLMENT_ID}");
    let active = || json!({"enrollment": machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, "active"), "retry_after_s": 60});
    let server = StandIn::new(vec![
        Step::new("GET", &route, active()).expect(|req| assert_eq!(req.bearer(), Some("old.token"))),
        Step::new("POST", format!("{route}/proof/challenge"), possession("refresh"))
            .expect(|req| {
                assert_eq!(req.body(), &json!({"purpose":"refresh"}));
                assert_eq!(req.bearer(), Some("old.token"));
            }),
        Step::new("POST", format!("{route}/refresh"), json!({"enrollment_token": "fresh.token", "expires_at_ms": "1900000000000"}))
            .expect(|req| assert_eq!(req.bearer(), Some("old.token"))),
        Step::new("GET", &route, active()).expect(|req| assert_eq!(req.bearer(), Some("fresh.token"))),
        Step::new("POST", format!("{route}/proof/challenge"), possession("collect"))
            .expect(|req| {
                assert_eq!(req.body(), &json!({"purpose":"collect"}));
                assert_eq!(req.bearer(), Some("fresh.token"));
            }),
        Step::new("POST", format!("{route}/collect"), json!({"status":"active", "enrollment_id": ENROLLMENT_ID, "key_id": KEY_ID, "created_at_ms": 1800000000000u64}))
            .expect(|req| assert_eq!(req.bearer(), Some("fresh.token"))),
    ]);
    bind_pending(&home, &server.client());
    let cli = || {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"));
        cmd.args(["--base-url", &server.base]);
        cmd.env("CK_ACCOUNT_TEST_NOW_MS", NOW.to_string());
        cmd.stdin(std::process::Stdio::null());
        cmd
    };
    let status = cli().arg("status").output().unwrap();
    assert_eq!(status.status.code(), Some(0));
    assert!(status.stderr.is_empty());
    assert_eq!(status.stdout, b"This computer was added to your account. It finishes by itself in a few minutes, or at once with `ck account login`.\n");

    let output = cli().args(["login", "--finish"]).output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        format!("{{\"state\":\"finished\",\"account_id\":\"{ACCOUNT}\"}}\n").into_bytes()
    );
    assert_eq!(
        Machine::load(&home.machine_path())
            .unwrap()
            .key_id
            .as_deref(),
        Some(KEY_ID)
    );
    assert!(!home.enrollment_path().exists());
    server.finish();
}

#[tokio::test]
async fn a_transport_error_while_waiting_backs_off_instead_of_failing() {
    let home = StateHome::without_machine();
    cortexkit_account_cli::enrollment_state::save(
        &home.enrollment_path(),
        &pending_state("t", None),
    )
    .unwrap();
    let mut state = Machine {
        account: ACCOUNT.into(),
        key_id: None,
        public_key_hex: COMPUTER_PUBLIC.into(),
        label: "Vector workstation".into(),
        vault_key_id: Some("signing:ck-account-machine:1".into()),
        enrollment_jti: None,
        signin_method: None,
    };
    state.save(&home.machine_path()).unwrap();
    // The stand-in closes the connection without replying, so the status read fails in
    // transport. The wait then backs off, and the next read finds the request cancelled.
    let server = StandIn::new(vec![
        Step::new(
            "GET",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
            Value::Null,
        )
        .disconnect(),
        Step::new(
            "GET",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
            json!({"enrollment": machine_enrollment(ENROLLMENT_ID, &public_key(SEED), "cancelled"), "retry_after_s": 60}),
        ),
    ]);
    let terminal = Scripted::new(&[]);
    let client = server.client();
    bind_pending(&home, &server.client());
    let error = state
        .wait_for_approval(&client, &TestSigner, &home.enrollment_path(), &terminal)
        .await
        .unwrap_err();
    assert!(matches!(error, machine::Error::EnrollmentCancelled));
    assert_eq!(terminal.waited(), [ERROR_POLL_SECONDS]);
    server.finish();
}

#[tokio::test]
async fn saved_approval_retries_busy_and_unavailable_reads_until_cancelled() {
    let home = StateHome::without_machine();
    cortexkit_account_cli::enrollment_state::save(
        &home.enrollment_path(),
        &pending_state("t", None),
    )
    .unwrap();
    let mut state = machine_state();
    state.key_id = None;
    state.save(&home.machine_path()).unwrap();
    let read = |state, delay| {
        Step::new(
            "GET",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
            json!({"enrollment": machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, state), "retry_after_s": delay}),
        )
        .expect(|request| assert!(request.bearer() == Some("t")))
    };
    let server = StandIn::new(vec![
        read("pending", 60)
            .refusal(429, "rate_limited")
            .header("Retry-After", "1200"),
        read("pending", 60)
            .refusal(503, "approval_unavailable")
            .header("Retry-After", "12"),
        read("pending", 60).status(502),
        read("pending", 800),
        read("cancelled", 60),
    ]);
    let client = server.client();
    bind_pending(&home, &client);
    let terminal = Scripted::new(&[]);
    let error = state
        .wait_for_approval(&client, &TestSigner, &home.enrollment_path(), &terminal)
        .await
        .unwrap_err();
    assert!(matches!(error, machine::Error::EnrollmentDeclined));
    assert_eq!(terminal.waited(), [900, 12, ERROR_POLL_SECONDS, 800]);
    server.finish();
}

/// Counts how often the person is told that the service gives no answer.
struct Told(Scripted, Cell<usize>);

impl Terminal for Told {
    fn prompt(&self, label: &str) -> Result<String, DevicesError> {
        self.0.prompt(label)
    }
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }
    async fn wait(&self, seconds: u64) {
        self.0.wait(seconds).await;
    }
    fn enrollment_progress(
        &self,
        progress: machine::EnrollmentProgress<'_>,
    ) -> Result<(), machine::Error> {
        if matches!(progress, machine::EnrollmentProgress::NoAnswer(_)) {
            self.1.set(self.1.get() + 1);
        }
        Ok(())
    }
}

/// A lost connection and an account that can't be used for a while say nothing about the
/// request. The person hears of it once for each time that it happens, not on every try.
#[tokio::test]
async fn a_request_without_an_answer_goes_on_and_says_so_once() {
    let home = StateHome::without_machine();
    cortexkit_account_cli::enrollment_state::save(
        &home.enrollment_path(),
        &pending_state("t", None),
    )
    .unwrap();
    let mut state = machine_state();
    state.key_id = None;
    state.save(&home.machine_path()).unwrap();
    let read = |state| {
        Step::new(
            "GET",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
            json!({"enrollment": machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, state), "retry_after_s": 60}),
        )
    };
    let server = StandIn::new(vec![
        read("pending").disconnect(),
        read("pending").refusal(403, "account_not_active"),
        read("pending"),
        read("pending").refusal(403, "account_not_active"),
        read("cancelled"),
    ]);
    bind_pending(&home, &server.client());
    let terminal = Told(Scripted::new(&[]), Cell::new(0));
    let error = state
        .wait_for_approval(
            &server.client(),
            &TestSigner,
            &home.enrollment_path(),
            &terminal,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, machine::Error::EnrollmentDeclined));
    // The account that can't be used is another reason than the lost connection before it.
    assert_eq!(terminal.1.get(), 3);
    assert_eq!(terminal.0.waited()[..2], [ERROR_POLL_SECONDS; 2]);
    server.finish();
}

/// An account that doesn't use device approval doesn't find a request for the account key
/// alone, so that answer doesn't end it.
#[tokio::test]
async fn a_request_for_the_account_key_alone_stays_when_it_is_not_found() {
    let home = StateHome::without_machine();
    cortexkit_account_cli::enrollment_state::save(
        &home.enrollment_path(),
        &pending_state("t", None),
    )
    .unwrap();
    let mut state = machine_state();
    state.key_id = None;
    state.save(&home.machine_path()).unwrap();
    let route = format!("/v1/machine/enrollments/{ENROLLMENT_ID}");
    let server = StandIn::new(vec![
        Step::new("GET", route, Value::Null).refusal(404, "enrollment_not_found")
    ]);
    bind_pending(&home, &server.client());
    let error = state
        .wait_for_approval(
            &server.client(),
            &TestSigner,
            &home.enrollment_path(),
            &Scripted::new(&[]),
        )
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("[enrollment_not_found]"),
        "{error}"
    );
    assert!(home.enrollment_path().exists());
    server.finish();
}

/// The service knows best how long it needs to install the key.
#[tokio::test]
async fn collection_waits_as_long_as_the_service_asks_within_its_bounds() {
    for (hint, expected) in [("60", 60), ("900", 900), ("1", 5), ("7200", 900)] {
        let home = StateHome::without_machine();
        cortexkit_account_cli::enrollment_state::save(
            &home.enrollment_path(),
            &pending_state("t", None),
        )
        .unwrap();
        let mut state = machine_state();
        state.key_id = None;
        state.save(&home.machine_path()).unwrap();
        let route = format!("/v1/machine/enrollments/{ENROLLMENT_ID}");
        let active = || {
            Step::new(
                "GET",
                &route,
                json!({"enrollment": machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, "active"), "retry_after_s": 60}),
            )
        };
        let proof = || {
            Step::new(
                "POST",
                format!("{route}/proof/challenge"),
                possession("collect"),
            )
        };
        let collect = |reply| Step::new("POST", format!("{route}/collect"), reply);
        let server = StandIn::new(vec![
            active(),
            proof(),
            collect(Value::Null)
                .refusal(503, "activation_pending")
                .header("Retry-After", hint),
            active(),
            proof(),
            collect(
                json!({"status": "active", "enrollment_id": ENROLLMENT_ID, "key_id": KEY_ID, "created_at_ms": 1800000000000u64}),
            ),
        ]);
        bind_pending(&home, &server.client());
        let terminal = Scripted::new(&[]);
        state
            .wait_for_approval(
                &server.client(),
                &TestSigner,
                &home.enrollment_path(),
                &terminal,
            )
            .await
            .unwrap();
        assert_eq!(terminal.waited(), [expected], "{hint}");
        server.finish();
    }
}

#[test]
fn poll_delays_stay_inside_the_documented_bounds() {
    for jitter in 0..40u64 {
        let next = next_poll_seconds(LOGIN_POLL_SECONDS, 0, 0, jitter);
        assert!((48..=72).contains(&next), "{next}");
    }
    assert_eq!(
        next_poll_seconds(LOGIN_POLL_SECONDS, 0, 1, 0),
        ERROR_POLL_SECONDS
    );
    // A young request is read every few seconds while the server says so.
    for jitter in 0..40u64 {
        for (hint, expected) in [(1, 4..=6), (5, 5..=6), (60, 60..=72)] {
            let next = next_poll_seconds(LOGIN_POLL_SECONDS, hint, 0, jitter);
            assert!(expected.contains(&next), "{hint}: {next}");
        }
    }
    assert!(next_poll_seconds(LOGIN_POLL_SECONDS, 90, 0, 0) >= 90);
    assert!(next_poll_seconds(LOGIN_POLL_SECONDS, 400, 1, 0) >= 400);
}

#[test]
fn the_test_public_key_constant_matches_the_test_signing_key() {
    assert_eq!(COMPUTER_PUBLIC, public_key(SEED));
}

#[test]
fn start_always_sends_the_build_platform() {
    let platform = machine::build_platform();
    assert!(
        matches!(platform, "macos" | "linux" | "windows"),
        "{platform}"
    );
}

/// A stored enrollment names a different key than this computer's. It is never adopted:
/// collection would prove a key this computer does not hold.
#[test]
fn a_stored_enrollment_for_another_key_does_not_belong_to_this_computer() {
    let other = cortexkit_account_cli::enrollment_state::Pending {
        service_origin: None,
        loaded: None,
        write_id: None,
        target_machine_key_id: None,
        account: ACCOUNT.into(),
        device_id: ENROLLMENT_ID.into(),
        ed25519_pubkey_hex: public_key([9; 32]),
        approval_fingerprint: fingerprint(&public_key([9; 32])),
        enrollment_token: zeroize::Zeroizing::new("x".into()),
        token_expires_at_ms: None,
        pair: None,
    };
    assert!(!cortexkit_account_cli::enrollment_state::belongs_to(
        &other,
        &machine_state()
    ));
    let mine = cortexkit_account_cli::enrollment_state::Pending {
        device_id: KEY_ID.into(),
        ..pending_state("t", None)
    };
    assert!(cortexkit_account_cli::enrollment_state::belongs_to(
        &mine,
        &machine_state()
    ));
}

// Start with recorded signing challenges so wrong-reply cases remain otherwise
// signable. The stand-in machine uses the same test key under its own device ID.
fn reply_vector(family: &str, action: Option<&str>) -> Value {
    let recorded: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/device-approval/machine.json"
    ))
    .unwrap();
    let mut challenge = recorded["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["family"] == family && action.is_none_or(|a| v["challenge"]["action"] == a))
        .unwrap()["challenge"]
        .clone();
    let actor = if family == "A" {
        "approver_device_id"
    } else {
        "actor_device_id"
    };
    challenge[actor] = json!(KEY_ID);
    challenge
}

fn self_challenge() -> Value {
    let mut challenge = reply_vector("D", Some("authorize"));
    challenge["target_device_id"] = json!(KEY_ID);
    challenge["target_approval_generation"] = challenge["actor_approval_generation"].clone();
    challenge["expires_at_ms"] = json!(EXPIRES.max(machine::now_ms() + 60_000).to_string());
    with_self_transcript(challenge)
}

fn with_self_transcript(mut challenge: Value) -> Value {
    use cortexkit_account_cli::device_transcript::{removal_transcript, RemovalChallenge};
    let typed: RemovalChallenge = serde_json::from_value(challenge.clone()).unwrap();
    let transcript = removal_transcript(&typed, KEY_ID).unwrap();
    challenge["transcript"] = json!(String::from_utf8(transcript).unwrap());
    challenge
}

fn reply_enrollment(c: &Value, state: &str) -> Value {
    let mut view = machine_enrollment(
        c["enrollment_id"].as_str().unwrap(),
        c["ed25519_pubkey_hex"].as_str().unwrap(),
        state,
    );
    view["device_id"] = c["target_device_id"].clone();
    view["state_version"] = c["enrollment_version"].clone();
    view["predecessor"] = c["predecessor"].clone();
    view
}

fn reply_removal(c: &Value, state: &str) -> Value {
    let mut view = machine_removal(state);
    for field in [
        "account",
        "removal_id",
        "kind",
        "target_roster",
        "target_device_id",
        "target_approval_generation",
        "target_approval_fingerprint",
        "ed25519_pubkey_hex",
    ] {
        view[field] = c[field].clone();
    }
    view["state_version"] = c["removal_version"].clone();
    view
}

fn reply_merge(c: &Value, state: &str) -> Value {
    let mut view = merge_view(state);
    for field in [
        "merge_id",
        "primary_account",
        "secondary_account",
        "primary_lifecycle_generation",
        "secondary_lifecycle_generation",
    ] {
        view[field] = c[field].clone();
    }
    view["state_version"] = c["merge_version"].clone();
    view
}

/// The first three reads of `devices list`: requests, removals and an empty notice inbox.
fn reply_roster(enrollments: Vec<Value>, removals: Vec<Value>) -> Vec<Step> {
    vec![
        Step::new(
            "GET",
            "/v1/machine/approvals",
            json!({"enrollments": enrollments, "cursor": null}),
        ),
        Step::new(
            "GET",
            "/v1/machine/removals",
            json!({"removals": removals, "cursor": null}),
        ),
        Step::new(
            "GET",
            "/v1/machine/notices?accept=account-deletion-v1",
            json!({"notices":[], "cursor":null}),
        ),
    ]
}

/// The only list that approving, cancelling or keeping one device reads: `approvals` or
/// `removals`, with the wanted one on the second page. The stand-in refuses every other read.
fn reply_only_list(route: &str, view: Value) -> Vec<Step> {
    let member = if route == "approvals" {
        "enrollments"
    } else {
        "removals"
    };
    let path = format!("/v1/machine/{route}");
    vec![
        Step::new(
            "GET",
            path.as_str(),
            json!({member: [], "cursor": "page-2"}),
        ),
        Step::new(
            "GET",
            format!("{path}?cursor=page-2"),
            json!({member: [view], "cursor": null}),
        ),
    ]
}

fn reply_nothing_signed(home: &StateHome, domain: &str, server: &StandIn) {
    let signed = fs::read_to_string(home._dir.path().join("signed-payloads")).unwrap();
    assert!(
        !signed.contains(domain),
        "unexpected signature for {domain}"
    );
    assert!(!server.requests().iter().any(|r| {
        r.method == "POST"
            && (r.path.ends_with("/approve")
                || r.path.ends_with("/cancel")
                || r.path == "/v1/machine/removals/self")
    }));
}

#[tokio::test]
async fn reply_action_context_is_bound_before_signing() {
    for action in ["approve", "cancel"] {
        for mismatch in ["challenge-account", "view-account", "both-accounts"] {
            let home = StateHome::with_machine();
            let mut challenge = reply_vector("A", Some(action));
            let mut view = reply_enrollment(&challenge, "pending");
            let id = challenge["enrollment_id"].as_str().unwrap().to_owned();
            let other = json!("01K00000000000000000000080");
            if mismatch != "view-account" {
                challenge["account"] = other.clone();
            }
            if mismatch != "challenge-account" {
                view["account"] = other;
            }
            let mut steps = token_steps();
            steps.extend(reply_only_list("approvals", view.clone()));
            // A bad roster account can be refused before fetching the challenge.
            if mismatch == "challenge-account" {
                steps.push(Step::new(
                    "POST",
                    format!("/v1/machine/approvals/{id}/challenge"),
                    challenge,
                ));
            }
            let server = StandIn::new(steps);
            let client = server.client();
            let command = devices(&server, &client);
            let terminal = Scripted::new(&[&code(view["ed25519_pubkey_hex"].as_str().unwrap())]);
            let outcome = if action == "approve" {
                command.approve(&id, &terminal).await
            } else {
                command.cancel(&id).await
            };
            assert!(outcome.is_err(), "{action}/{mismatch} accepted");
            reply_nothing_signed(&home, &format!("cortexkit-machine-{action}|"), &server);
            server.finish();
        }
    }
}

#[tokio::test]
async fn reply_removal_context_is_bound_before_signing() {
    for mismatch in ["account", "generation", "both-accounts", "version"] {
        let home = StateHome::with_machine();
        let mut challenge = reply_vector("D", Some("cancel"));
        let mut view = reply_removal(&challenge, "pending");
        let id = challenge["removal_id"].as_str().unwrap().to_owned();
        match mismatch {
            "account" => challenge["account"] = json!("01K00000000000000000000080"),
            "both-accounts" => {
                challenge["account"] = json!("01K00000000000000000000080");
                view["account"] = challenge["account"].clone();
            }
            "generation" => challenge["target_approval_generation"] = json!("6"),
            _ => challenge["removal_version"] = json!("8"),
        }
        let mut steps = token_steps();
        steps.extend(reply_only_list("removals", view));
        if mismatch != "both-accounts" {
            steps.push(Step::new(
                "POST",
                format!("/v1/machine/removals/{id}/challenge"),
                challenge,
            ));
        }
        let server = StandIn::new(steps);
        let client = server.client();
        assert!(devices(&server, &client).removal_cancel(&id).await.is_err());
        reply_nothing_signed(&home, "cortexkit-machine-removal-cancel|", &server);
        server.finish();
    }
}

#[tokio::test]
async fn reply_merge_detail_and_actor_are_bound_before_signing() {
    for mismatch in ["id", "accounts", "actor-account"] {
        let home = StateHome::with_machine();
        let mut challenge = reply_vector("M", None);
        let mut view = reply_merge(&challenge, "pending");
        let id = challenge["merge_id"].as_str().unwrap().to_owned();
        match mismatch {
            "id" => view["merge_id"] = json!(MERGE_ID),
            "accounts" => view["primary_account"] = json!("01K00000000000000000000080"),
            _ => challenge["actor_account"] = challenge["secondary_account"].clone(),
        }
        let mut steps = token_steps();
        steps.push(Step::new(
            "GET",
            format!("/v1/machine/merges/{id}"),
            json!({"merge": view}),
        ));
        if mismatch == "actor-account" {
            steps.push(Step::new(
                "POST",
                format!("/v1/machine/merges/{id}/challenge"),
                challenge,
            ));
        }
        let server = StandIn::new(steps);
        let client = server.client();
        assert!(devices(&server, &client).merge_cancel(&id).await.is_err());
        reply_nothing_signed(&home, "cortexkit-machine-merge-cancel|", &server);
        server.finish();
    }
}

#[tokio::test]
async fn reply_self_removal_is_bound_before_signing() {
    for mismatch in [
        "target",
        "account",
        "public-key",
        "generation",
        "transcript",
        "matching",
        "matching-name",
        "matching-scrubbed-name",
        "matching-shadowed-id",
        "matching-word",
        "matching-public",
    ] {
        let home = StateHome::with_machine();
        let mut challenge = self_challenge();
        match mismatch {
            "target" => challenge["target_device_id"] = json!(OTHER_KEY_ID),
            "account" => challenge["account"] = json!("01K00000000000000000000080"),
            "generation" => challenge["target_approval_generation"] = json!("6"),
            "public-key" => {
                challenge["ed25519_pubkey_hex"] = json!(public_key([9; 32]));
                challenge["target_approval_fingerprint"] = json!(fingerprint(&public_key([9; 32])));
            }
            _ => {}
        }
        challenge = with_self_transcript(challenge);
        if mismatch == "transcript" {
            challenge["transcript"] =
                json!(format!("{}\n", challenge["transcript"].as_str().unwrap()));
        }
        let mut steps = token_steps();
        let name = if mismatch == "matching-scrubbed-name" {
            "Local\u{200b} computer"
        } else {
            "Local computer"
        };
        let mut keys = vec![live_key(KEY_ID, name, None)];
        if mismatch == "matching-shadowed-id" {
            keys.push(live_key(OTHER_KEY_ID, KEY_ID, None));
        }
        steps.push(keys_step(json!(keys)));
        if matches!(
            mismatch,
            "matching-name" | "matching-scrubbed-name" | "matching-word"
        ) {
            steps.last_mut().unwrap().path = LINKED_KEYS_ROUTE.into();
        }
        steps.push(Step::new(
            "POST",
            "/v1/machine/removals/self/challenge",
            challenge.clone(),
        ));
        if mismatch.starts_with("matching") {
            steps.push(Step::new(
                "POST",
                "/v1/machine/removals/self",
                json!({"removal": reply_removal(&challenge, "retiring")}),
            ));
        }
        let server = StandIn::new(steps);
        let client = server.client();
        let target = match mismatch {
            "matching-name" | "matching-scrubbed-name" => "Local computer",
            "matching-word" => "this-computer",
            "matching-public" => COMPUTER_PUBLIC,
            _ => KEY_ID,
        };
        // The last computer asks once, also if a name was given. Any other prompt would find no
        // answer here and fail.
        let last = mismatch != "matching-shadowed-id";
        let answers: &[&str] = if mismatch.starts_with("matching") && last {
            &["y"]
        } else {
            &[]
        };
        let outcome = devices(&server, &client)
            .remove(target, None, &Scripted::new(answers))
            .await;
        if mismatch.starts_with("matching") {
            assert!(outcome.is_ok(), "{outcome:?}");
        } else {
            assert!(outcome.is_err());
            reply_nothing_signed(&home, "cortexkit-machine-removal-authorize|", &server);
        }
        server.finish();
    }
}

#[tokio::test]
async fn the_shortcut_is_ambiguous_with_another_computers_displayed_name() {
    let _home = StateHome::with_machine();
    let mut steps = token_steps();
    steps.push(linked_keys_step(json!([
        live_key(KEY_ID, "Local computer", None),
        live_key(OTHER_KEY_ID, "this-\u{200b}computer", None),
    ])));
    let server = StandIn::new(steps);
    let client = server.client();
    let error = devices(&server, &client)
        .remove("this-computer", None, &Scripted::new(&[]))
        .await
        .unwrap_err()
        .to_string();
    for part in ["Nothing was removed", KEY_ID, OTHER_KEY_ID] {
        assert!(error.contains(part));
    }
    // Nothing was asked of the service after the list.
    server.finish();
}

#[tokio::test]
async fn removal_counts_displayed_name_collisions_and_rejects_truncated_names() {
    for (target, local, other, expected) in [
        (
            "Desk".to_owned(),
            "Desk",
            "De\u{200b}sk".to_owned(),
            "More than one computer",
        ),
        (
            "x".repeat(64),
            "Desk",
            "x".repeat(65),
            "doesn't show the full name",
        ),
    ] {
        let _home = StateHome::with_machine();
        let mut steps = token_steps();
        steps.push(linked_keys_step(json!([
            live_key(KEY_ID, local, None),
            live_key(OTHER_KEY_ID, &other, None),
        ])));
        let server = StandIn::new(steps);
        let client = server.client();
        let result = devices(&server, &client)
            .remove(&target, None, &Scripted::new(&[]))
            .await;
        assert!(
            matches!(result, Err(DevicesError::Usage(text)) if text.contains(expected) && text.contains("key ID"))
        );
        server.finish();
    }
}

#[tokio::test]
async fn reply_action_completion_requires_matching_identity_and_terminal_state() {
    for action in ["approve", "cancel"] {
        for mismatch in ["state", "id", "account", "target", "malformed", "matching"] {
            let home = StateHome::with_machine();
            let challenge = reply_vector("A", Some(action));
            let view = reply_enrollment(&challenge, "pending");
            let id = challenge["enrollment_id"].as_str().unwrap().to_owned();
            let mut completed = reply_enrollment(
                &challenge,
                if action == "approve" {
                    "active"
                } else {
                    "cancelled"
                },
            );
            completed["state_version"] = json!("99");
            match mismatch {
                "state" => completed["state"] = json!("pending"),
                "id" => completed["enrollment_id"] = json!(ENROLLMENT_ID),
                "account" => completed["account"] = json!("01K00000000000000000000080"),
                "target" => completed["device_id"] = json!(OTHER_KEY_ID),
                "malformed" => completed["state_version"] = json!(99),
                _ => {}
            }
            let pending = if action == "cancel" {
                cortexkit_account_cli::enrollment_state::save(
                    &home.enrollment_path(),
                    &pending_state("preserved-token", None),
                )
                .unwrap();
                Some(fs::read(home.enrollment_path()).unwrap())
            } else {
                None
            };
            let stored = fs::read(home.machine_path()).unwrap();
            let mut steps = token_steps();
            steps.extend(reply_only_list("approvals", view.clone()));
            steps.push(Step::new(
                "POST",
                format!("/v1/machine/approvals/{id}/challenge"),
                challenge,
            ));
            steps.push(Step::new(
                "POST",
                format!("/v1/machine/approvals/{id}/{action}"),
                json!({"enrollment": completed}),
            ));
            let server = StandIn::new(steps);
            let client = server.client();
            let command = devices(&server, &client);
            let terminal = Scripted::new(&[&code(view["ed25519_pubkey_hex"].as_str().unwrap())]);
            let outcome = if action == "approve" {
                command.approve(&id, &terminal).await
            } else {
                command.cancel(&id).await
            };
            if mismatch == "matching" {
                assert!(outcome.is_ok(), "{outcome:?}");
            } else {
                let error = outcome.expect_err(mismatch).to_string();
                assert!(error.contains("unconfirmed"), "{error}");
                assert_eq!(fs::read(home.machine_path()).unwrap(), stored);
                if let Some(pending) = pending {
                    assert_eq!(fs::read(home.enrollment_path()).unwrap(), pending);
                }
            }
            server.finish();
        }
    }
}

/// Nothing is asked before a cancellation, so nothing may read like a question.
#[test]
fn cancelling_a_request_says_what_happens_and_asks_nothing() {
    let _home = StateHome::with_machine();
    let challenge = reply_vector("A", Some("cancel"));
    let id = challenge["enrollment_id"].as_str().unwrap();
    let mut completed = reply_enrollment(&challenge, "cancelled");
    completed["state_version"] = json!("99");
    let mut steps = token_steps();
    steps.extend(reply_only_list(
        "approvals",
        reply_enrollment(&challenge, "pending"),
    ));
    steps.push(Step::new(
        "POST",
        format!("/v1/machine/approvals/{id}/challenge"),
        challenge.clone(),
    ));
    steps.push(Step::new(
        "POST",
        format!("/v1/machine/approvals/{id}/cancel"),
        json!({"enrollment": completed}),
    ));
    let server = StandIn::new(steps);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["--base-url", &server.base, "devices", "cancel", id])
        .output()
        .unwrap();
    server.finish();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.starts_with("Cancelling this device request.\n"),
        "{text}"
    );
    assert!(text.contains("Cancelled the request for "), "{text}");
    assert!(!text.contains('?'), "{text}");
}

#[tokio::test]
async fn reply_veto_completion_requires_matching_identity_and_cancelled_state() {
    for family in ["M", "D"] {
        for mismatch in [
            "pending",
            "closing",
            "merged",
            "unknown",
            "id",
            "account",
            "generation",
            "malformed",
            "matching",
        ] {
            let home = StateHome::with_machine();
            let challenge = reply_vector(family, (family == "D").then_some("cancel"));
            let id_field = if family == "D" {
                "removal_id"
            } else {
                "merge_id"
            };
            let id = challenge[id_field].as_str().unwrap().to_owned();
            let mut completed = if family == "D" {
                reply_removal(&challenge, "cancelled")
            } else {
                reply_merge(&challenge, "cancelled")
            };
            completed["state_version"] = json!("99");
            match mismatch {
                "id" => completed[id_field] = json!(MERGE_ID),
                "account" => {
                    completed[if family == "D" {
                        "account"
                    } else {
                        "secondary_account"
                    }] = json!("01K00000000000000000000080")
                }
                "generation" => {
                    completed[if family == "D" {
                        "target_approval_generation"
                    } else {
                        "secondary_lifecycle_generation"
                    }] = json!("12")
                }
                "malformed" => completed["state_version"] = json!(99),
                "matching" => {}
                state => completed["state"] = json!(state),
            }
            let mut steps = token_steps();
            let route = if family == "D" {
                steps.extend(reply_only_list(
                    "removals",
                    reply_removal(&challenge, "pending"),
                ));
                "removals"
            } else {
                steps.push(Step::new(
                    "GET",
                    format!("/v1/machine/merges/{id}"),
                    json!({"merge": reply_merge(&challenge, "pending")}),
                ));
                "merges"
            };
            steps.push(Step::new(
                "POST",
                format!("/v1/machine/{route}/{id}/challenge"),
                challenge,
            ));
            steps.push(Step::new(
                "POST",
                format!("/v1/machine/{route}/{id}/cancel"),
                if family == "D" {
                    json!({"removal": completed})
                } else {
                    json!({"merge": completed})
                },
            ));
            let server = StandIn::new(steps);
            let client = server.client();
            let command = devices(&server, &client);
            let outcome = if family == "D" {
                command.removal_cancel(&id).await
            } else {
                command.merge_cancel(&id).await
            };
            if mismatch == "matching" {
                assert!(outcome.is_ok(), "{outcome:?}");
            } else {
                let error = outcome.expect_err(mismatch).to_string();
                assert!(error.contains("unconfirmed"), "{error}");
            }
            server.finish();
            let _ = home;
        }
    }
}

#[test]
fn reply_rejected_notices_escape_both_untrusted_fields() {
    for field in ["kind", "notice_id"] {
        let _home = StateHome::with_machine();
        let mut rejected = notice(
            "device-approval-v1",
            machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, "pending"),
            ENROLLMENT_ID,
            "1",
        );
        rejected[field] = json!("\u{1b}[2J\u{1b}[Hnotice-marker\nforged-line");
        let mut steps = token_steps();
        steps.extend(reply_roster(vec![], vec![]));
        steps[4] = Step::new(
            "GET",
            "/v1/machine/notices?accept=account-deletion-v1",
            json!({"notices": [rejected], "cursor": null}),
        );
        steps.push(Step::new(
            "GET",
            "/v1/machine/merges",
            json!({"merges": [], "cursor": null}),
        ));
        steps.push(linked_keys_step(json!([])));
        let server = StandIn::new(steps);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args([
                "--base-url",
                &server.base,
                "--no-browser",
                "devices",
                "list",
                "--all",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("notice-marker"), "{text:?}");
        assert!(
            !text.contains('\u{1b}') && !text.contains("\nforged-line"),
            "{text:?}"
        );
        assert!(!server.requests().iter().any(|r| r.path.ends_with("/ack")));
        server.finish();
    }
}

#[test]
fn reply_delete_union_rejects_duplicates_and_non_success_shapes() {
    let removal = machine_removal("pending");
    let pending = format!(r#"{{"status":"pending","removal":{removal}}}"#);
    assert!(matches!(
        DeleteReply::decode(pending.as_bytes()).unwrap(),
        DeleteReply::Pending(_)
    ));
    for state in ["retiring", "removed", "rotated"] {
        let valid = json!({"status": "retiring", "removal": machine_removal(state)});
        assert!(matches!(
            DeleteReply::decode(valid.to_string().as_bytes()).unwrap(),
            DeleteReply::Retiring(_)
        ));
    }
    let revoked = r#"{"revoked":true,"relay_propagation":"pending"}"#;
    assert!(matches!(
        DeleteReply::decode(revoked.as_bytes()).unwrap(),
        DeleteReply::Revoked
    ));
    for invalid in [
        r#"{"revoked":false,"revoked":true,"relay_propagation":"pending"}"#.to_owned(),
        r#"{"revoked":true,"relay_propagation":"pending","relay_propagation":"pending"}"#
            .to_owned(),
        r#"{"revoked":true,"relay_propagation":null}"#.to_owned(),
        r#"{"revoked":true,"relay_propagation":"complete"}"#.to_owned(),
        r#"{"revoked":true,"relay_propagation":{}}"#.to_owned(),
        r#"{"revoked":true,"relay_propagation":"pending","extra":null}"#.to_owned(),
        format!(r#"{{"status":"pending","status":"pending","removal":{removal}}}"#),
        format!(r#"{{"status":"pending","removal":{removal},"removal":{removal}}}"#),
        pending.replacen(
            "\"account\":",
            "\"account\":\"01K00000000000000000000080\",\"account\":",
            1,
        ),
        format!(r#"{{"status":"pending","removal":{removal},"extra":null}}"#),
        format!(r#"{{"status":"pending","removal":{removal},"revoked":null}}"#),
        pending.replace("\"state\":\"pending\"", "\"state\":\"cancelled\""),
    ] {
        assert!(
            DeleteReply::decode(invalid.as_bytes()).is_err(),
            "accepted {invalid}"
        );
    }
}

#[tokio::test]
async fn reply_withdraw_completion_requires_matching_enrolling_key_and_cancelled_state() {
    for mismatch in ["state", "id", "account", "key", "matching"] {
        let home = StateHome::with_machine();
        let mut completed = machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, "cancelled");
        match mismatch {
            "state" => completed["state"] = json!("active"),
            "id" => completed["enrollment_id"] = json!(REMOVAL_ID),
            "account" => completed["account"] = json!("01K00000000000000000000080"),
            "key" => {
                completed = machine_enrollment(ENROLLMENT_ID, &public_key([9; 32]), "cancelled")
            }
            _ => {}
        }
        let server = StandIn::new(vec![
            Step::new(
                "POST",
                format!("/v1/machine/enrollments/{ENROLLMENT_ID}/proof/challenge"),
                possession("withdraw"),
            ),
            Step::new(
                "POST",
                format!("/v1/machine/enrollments/{ENROLLMENT_ID}/cancel"),
                json!({"enrollment": completed}),
            ),
        ]);
        // The pending bearer is only ever sent to the origin that issued it, so the
        // saved record names the stand-in's origin.
        let mut pending = pending_state("enrollment-token", None);
        pending.service_origin = Some(
            server
                .client()
                .url("/")
                .unwrap()
                .origin()
                .ascii_serialization(),
        );
        cortexkit_account_cli::enrollment_state::save(&home.enrollment_path(), &pending).unwrap();
        let stored = fs::read(home.enrollment_path()).unwrap();
        let enrollment = cortexkit_account_cli::approval::Enrollment::from_stored(
            pending,
            home.enrollment_path(),
        );
        let outcome = enrollment.cancel(&server.client(), &TestSigner).await;
        if mismatch == "matching" {
            assert!(outcome.is_ok(), "{outcome:?}");
        } else {
            let error = outcome.expect_err(mismatch).to_string();
            assert!(error.contains("unconfirmed"), "{error}");
        }
        assert_eq!(fs::read(home.enrollment_path()).unwrap(), stored);
        server.finish();
    }
}

/// Runs `ck account devices cancel` as a person who answers `answers`.
async fn cancel_or_withdraw(
    server: &StandIn,
    id: Option<&str>,
    answers: &[&str],
) -> Result<(), DevicesError> {
    let client = server.client();
    devices(server, &client)
        .cancel_or_withdraw(id, &Scripted::new(answers))
        .await
}

fn waiting_home(client: &cortexkit_account_cli::client::AccountClient) -> StateHome {
    let home = StateHome::without_machine();
    let mut machine = machine_state();
    machine.key_id = None;
    machine.enrollment_jti = Some(NOTICE_ID.into());
    machine.save(&home.machine_path()).unwrap();
    cortexkit_account_cli::enrollment_state::save(
        &home.enrollment_path(),
        &pending_state("own.token", None),
    )
    .unwrap();
    bind_pending(&home, client);
    home
}

fn withdraw_challenge() -> Step {
    Step::new(
        "POST",
        format!("/v1/machine/enrollments/{ENROLLMENT_ID}/proof/challenge"),
        possession("withdraw"),
    )
    .expect(|request| assert_eq!(request.body(), &json!({"purpose": "withdraw"})))
}

fn withdraw_step() -> Step {
    Step::new(
        "POST",
        format!("/v1/machine/enrollments/{ENROLLMENT_ID}/cancel"),
        json!({"enrollment": machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, "cancelled")}),
    )
}

/// Somebody who changes their mind on a borrowed computer has only that computer at hand.
#[tokio::test]
async fn a_waiting_computer_withdraws_its_own_request() {
    for id in [None, Some(ENROLLMENT_ID)] {
        let server = StandIn::new(vec![withdraw_challenge(), withdraw_step()]);
        let home = waiting_home(&server.client());
        cancel_or_withdraw(&server, id, &["y"]).await.unwrap();
        assert!(!home.enrollment_path().exists());
        let machine = Machine::load(&home.machine_path()).unwrap();
        assert!(machine.key_id.is_none() && machine.enrollment_jti.is_none());
        // Nothing is left that a login or a second withdrawal could go on with.
        let error = cancel_or_withdraw(&server, None, &["y"]).await.unwrap_err();
        assert!(
            error.to_string().contains("no request that waits"),
            "{error}"
        );
        server.finish();
    }
}

#[tokio::test]
async fn a_request_stays_until_its_withdrawal_is_confirmed() {
    let already_in = || withdraw_challenge().refusal(409, "enrollment_already_active");
    for (answer, steps, text) in [
        ("n", vec![], "Nothing was withdrawn."),
        (
            "y",
            vec![withdraw_challenge(), withdraw_step().disconnect()],
            "unconfirmed",
        ),
        ("y", vec![already_in()], "was let in already"),
    ] {
        let server = StandIn::new(steps);
        let home = waiting_home(&server.client());
        let saved = fs::read(home.enrollment_path()).unwrap();
        let error = cancel_or_withdraw(&server, None, &[answer])
            .await
            .unwrap_err();
        assert!(error.to_string().contains(text), "{error}");
        assert_eq!(fs::read(home.enrollment_path()).unwrap(), saved);
        server.finish();
    }

    // The first try did arrive, so the second one finds that the request is over.
    let over = withdraw_challenge().refusal(409, "enrollment_cancelled");
    let server = StandIn::new(vec![over]);
    let home = waiting_home(&server.client());
    cancel_or_withdraw(&server, None, &["y"]).await.unwrap();
    assert!(!home.enrollment_path().exists());
    server.finish();
}

/// The ID of the account key can be saved while its request still waits. Login says then that the
/// computer waits and how to withdraw the request, so that has to work, too.
#[tokio::test]
async fn a_computer_whose_saved_key_still_waits_can_withdraw_its_request() {
    use cortexkit_account_cli::{devices::Session, enrollment_state};
    let with_key = |server: &StandIn| {
        let home = waiting_home(&server.client());
        machine_state().save(&home.machine_path()).unwrap();
        let mut pending = enrollment_state::load(&home.enrollment_path())
            .unwrap()
            .unwrap();
        pending.target_machine_key_id = Some(KEY_ID.into());
        enrollment_state::save(&home.enrollment_path(), &pending).unwrap();
        home
    };
    let waits = || token_steps().remove(0).refusal(403, "device_pending");
    let server = StandIn::new(vec![
        waits(),
        waits(),
        waits(),
        withdraw_challenge(),
        withdraw_step(),
    ]);
    let home = with_key(&server);
    let client = server.client();
    let error = devices(&server, &client)
        .list(&Scripted::new(&[]), false)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("is waiting for approval"),
        "{error}"
    );
    assert!(home.enrollment_path().exists());
    cancel_or_withdraw(&server, None, &["y"]).await.unwrap();
    assert!(!home.enrollment_path().exists());
    // The next login starts anew instead of waiting with a key that never worked.
    assert_eq!(Machine::load(&home.machine_path()).unwrap().key_id, None);
    server.finish();
    drop(home);

    // With a key that works, the saved request is only a leftover.
    let mut steps = token_steps();
    steps.extend(token_steps());
    let server = StandIn::new(steps);
    let home = with_key(&server);
    let error = cancel_or_withdraw(&server, None, &[]).await.unwrap_err();
    assert!(error.to_string().contains("was let in already"), "{error}");
    assert!(home.enrollment_path().exists());
    let mut session = Session::load().unwrap();
    session
        .reconcile(&server.client(), &Scripted::new(&[]))
        .await
        .unwrap();
    assert!(!home.enrollment_path().exists());
    assert_eq!(
        Machine::load(&home.machine_path())
            .unwrap()
            .key_id
            .as_deref(),
        Some(KEY_ID)
    );
    server.finish();
}

/// Such a request is over already, so nothing has to be confirmed by the service.
#[tokio::test]
async fn a_request_of_a_deleted_account_can_be_withdrawn() {
    let server = StandIn::new(vec![withdraw_challenge().refusal(403, "account_deleted")]);
    let home = waiting_home(&server.client());
    cancel_or_withdraw(&server, None, &["y"]).await.unwrap();
    assert!(!home.enrollment_path().exists());
    let machine = Machine::load(&home.machine_path()).unwrap();
    assert!(machine.key_id.is_none() && machine.enrollment_jti.is_none());
    server.finish();
}

/// Reading the request shows a cancellation as its state, but a token that has to be renewed
/// first is refused. The list drops the request in both cases, and only then.
#[tokio::test]
async fn a_cancellation_that_only_the_renewal_names_clears_the_request() {
    use cortexkit_account_cli::{devices::Session, enrollment_state};
    for (status, code, over) in [
        (409, "enrollment_cancelled", true),
        (403, "account_deleted", true),
        (409, "account_deletion_pending", false),
        (404, "enrollment_not_found", false),
        (503, "enrollment_cancelled", false),
    ] {
        let path = format!("/v1/machine/enrollments/{ENROLLMENT_ID}/proof/challenge");
        let server = StandIn::new(vec![
            Step::new("POST", path, Value::Null).refusal(status, code)
        ]);
        let home = waiting_home(&server.client());
        let mut pending = enrollment_state::load(&home.enrollment_path())
            .unwrap()
            .unwrap();
        pending.token_expires_at_ms = Some(NOW);
        enrollment_state::save(&home.enrollment_path(), &pending).unwrap();
        let mut session = Session::load().unwrap();
        let outcome = session
            .reconcile(&server.client(), &Scripted::new(&[]))
            .await;
        assert_eq!(outcome.is_ok(), over, "{code}");
        assert_eq!(home.enrollment_path().exists(), !over, "{code}");
        let machine = Machine::load(&home.machine_path()).unwrap();
        assert_eq!(machine.enrollment_jti.is_none(), over, "{code}");
        server.finish();
    }
}

#[tokio::test]
async fn a_waiting_computer_cannot_cancel_another_request_or_disturb_a_login() {
    let pending = machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, "pending");
    let server = StandIn::new(vec![Step::new(
        "GET",
        format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
        json!({"enrollment": pending, "retry_after_s": 60}),
    )]);
    let home = waiting_home(&server.client());
    let saved = fs::read(home.enrollment_path()).unwrap();
    let error = cancel_or_withdraw(&server, Some(REMOVAL_ID), &["y"])
        .await
        .unwrap_err();
    assert!(error.to_string().contains("waits for approval"), "{error}");

    let _login =
        cortexkit_account_cli::enrollment_state::TransitionLock::acquire(&home.enrollment_path())
            .unwrap();
    let error = cancel_or_withdraw(&server, None, &["y"]).await.unwrap_err();
    assert!(error.to_string().contains("press Ctrl-C there"), "{error}");
    assert_eq!(fs::read(home.enrollment_path()).unwrap(), saved);
    server.finish();
}

/// Another login replaces this computer's request after the command has read it, and before the
/// command has the lock.
struct Replacing<'a> {
    terminal: Scripted,
    path: PathBuf,
    newer: &'a cortexkit_account_cli::enrollment_state::Pending,
}

impl Terminal for Replacing<'_> {
    fn prompt(&self, label: &str) -> Result<String, DevicesError> {
        self.terminal.prompt(label)
    }
    fn now_ms(&self) -> u64 {
        self.terminal.now_ms()
    }
    async fn wait(&self, seconds: u64) {
        self.terminal.wait(seconds).await;
    }
    fn interactive(&self) -> bool {
        cortexkit_account_cli::enrollment_state::save(&self.path, self.newer).unwrap();
        true
    }
}

#[tokio::test]
async fn a_withdrawal_never_takes_a_request_that_replaced_the_chosen_one() {
    use cortexkit_account_cli::enrollment_state::load;
    for id in [None, Some(ENROLLMENT_ID)] {
        let server = StandIn::new(vec![]);
        let client = server.client();
        let home = waiting_home(&client);
        let mut newer = load(&home.enrollment_path()).unwrap().unwrap();
        newer.device_id = REMOVAL_ID.into();
        let terminal = Replacing {
            terminal: Scripted::new(&["y"]),
            path: home.enrollment_path(),
            newer: &newer,
        };
        let error = devices(&server, &client)
            .cancel_or_withdraw(id, &terminal)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("has another request now"), "{error}");
        assert!(terminal.terminal.asked.lock().unwrap().is_empty());
        let kept = load(&home.enrollment_path()).unwrap().unwrap();
        assert_eq!(kept.device_id, REMOVAL_ID);
        assert!(server.requests().is_empty());
        server.finish();
    }
}

/// The output can go to a file while the input is still a terminal. Nobody sees the question
/// then, so the next line that the person types must not answer it.
#[cfg(unix)]
#[test]
fn a_question_that_goes_to_a_file_reads_no_answer() {
    use std::{
        io::{Read, Write},
        os::fd::{AsRawFd, FromRawFd},
        process::Command,
    };
    for removes in [false, true] {
        let mut steps = Vec::new();
        if removes {
            steps = token_steps();
            steps.push(linked_keys_step(json!([live_key(
                KEY_ID,
                "Local computer",
                None
            )])));
        }
        let expected_requests = steps.len();
        let server = StandIn::new(steps);
        let (home, args, refusal) = if removes {
            (
                StateHome::with_machine(),
                vec!["remove", "Local computer"],
                "is this very computer",
            )
        } else {
            (
                waiting_home(&server.client()),
                vec!["cancel"],
                "Run it in a terminal",
            )
        };

        let (mut person, mut terminal) = (-1, -1);
        // Both descriptors are initialized and owned after a successful openpty.
        let opened = unsafe {
            libc::openpty(
                &mut person,
                &mut terminal,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(opened, 0);
        let (mut person, mut terminal) = unsafe {
            (
                fs::File::from_raw_fd(person),
                fs::File::from_raw_fd(terminal),
            )
        };
        person.write_all(b"y\n").unwrap();

        let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .env_remove("CK_ACCOUNT_TEST_ASSUME_TTY")
            .args(["--base-url", &server.base, "devices"])
            .args(args)
            .stdin(terminal.try_clone().unwrap())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(refusal), "{error}");
        assert_eq!(server.requests().len(), expected_requests);
        assert_eq!(home.enrollment_path().exists(), !removes);

        // The typed line is still there. If it isn't, this read fails and doesn't wait.
        let set = unsafe { libc::fcntl(terminal.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        assert_eq!(set, 0);
        let mut typed = [0; 2];
        terminal.read_exact(&mut typed).unwrap();
        assert_eq!(&typed, b"y\n");
        server.finish();
    }
}

/// The service lists a request only until it is approved. Until the new computer is in,
/// the owner can still stop it with the id from the list of this computer.
#[tokio::test]
async fn an_approved_request_can_still_be_cancelled() {
    for installed in [false, true] {
        let _home = StateHome::with_machine();
        let challenge = reply_vector("A", Some("cancel"));
        let id = challenge["enrollment_id"].as_str().unwrap().to_owned();
        let mut approved = reply_enrollment(&challenge, "active");
        approved["installation_acknowledged"] = json!(false);
        approved["access_ready"] = json!(false);
        let version = approved["state_version"].as_str().unwrap().to_owned();
        let mut steps = token_steps();
        steps.push(Step::new(
            "GET",
            "/v1/machine/approvals",
            json!({"enrollments": [], "cursor": null}),
        ));
        steps.push(Step::new(
            "GET",
            "/v1/machine/notices?accept=account-deletion-v1",
            json!({"notices": [notice("device-approval-v1", approved.clone(), &id, &version)],
                "cursor": null}),
        ));
        let ask = Step::new(
            "POST",
            format!("/v1/machine/approvals/{id}/challenge"),
            challenge.clone(),
        );
        if installed {
            steps.push(ask.refusal(409, "enrollment_already_active"));
        } else {
            let mut cancelled = approved.clone();
            cancelled["state"] = json!("cancelled");
            steps.push(ask);
            steps.push(Step::new(
                "POST",
                format!("/v1/machine/approvals/{id}/cancel"),
                json!({"enrollment": cancelled}),
            ));
        }
        let server = StandIn::new(steps);
        let outcome = cancel_or_withdraw(&server, Some(&id), &[]).await;
        assert_eq!(outcome.is_ok(), !installed, "{outcome:?}");
        if let Err(error) = outcome {
            let advice = cortexkit_account_cli::devices::describe(&error).unwrap();
            for list in ["ck account devices remove", "ck callosum devices remove"] {
                assert!(advice.contains(list), "{advice}");
            }
        }
        server.finish();
    }
}
