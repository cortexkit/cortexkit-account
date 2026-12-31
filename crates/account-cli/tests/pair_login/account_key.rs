//! `ck account login --pair` on a computer whose Connected Devices is in an account
//! already, so that only the account key can be missing. The runs that apps test against
//! are recorded in `fixtures/login-pair-account-key-v1`.

use super::interactive::run_in_terminal;
use super::start_again::{
    assert_joined, join_steps, plain_login, save_lost_request, vault_keys, with_two_keys,
    SECOND_KEY_ID,
};
use super::*;
use crate::support::standin;
use cortexkit_account_cli::{
    client::Pause,
    machine_identity::{Confirmation, Confirmer},
    machine_signer::{MachineSigner, Signature},
};
use sha2::{Digest, Sha256};
use std::{cell::Cell, path::Path, process::Output};

/// The refusal as Connected Devices sends it, byte for byte. The account is made up.
const REFUSAL: &str = r#"{"error":{"code":"fed_join_refused","message":"this computer has already joined an account","detail":{"account_id":"01MAMKB8F6N8PXEQ1VVQQ8JTQS","reason":"already_joined"}}}"#;
const REFUSAL_ACCOUNT: &str = "01MAMKB8F6N8PXEQ1VVQQ8JTQS";
const START: &str = "/v1/machine/enroll/start";
const KEYS: &str = "/v1/machine/keys";
pub(super) const NEW_KEY_ID: &str = "01BX5ZZKBKACTAV9WEVGEMMVS1";
const ONLY_ITS_KEY: &str =
    "Connected Devices on this computer is already in an account, so only its account key is added. Sign in to that same account. To join another one, press Ctrl-C, run `ck callosum devices remove this-computer`, then sign in here again.";
const BACK: &str = "This computer is back in your account. Pair it again with your other computers: `ck callosum pair --computer <name>`, or on the Devices page of Alfonso.";
pub(super) const ELSEWHERE: &str = "Connected Devices on this computer is still in another account. Sign it out first with `ck callosum devices remove this-computer`, then sign in here again.";
const NO_ACCOUNT_NAMED: &str = "Connected Devices on this computer is already signed in, so only the account key can be missing. Run `ck account login` without --pair to add it.";

const REDIRECT: Asked = Asked {
    pair: false,
    paste: false,
};
const PASTE: Asked = Asked {
    pair: false,
    paste: true,
};

fn material_step(replay: &PairReplay, exit: i32, reply: &str) -> Value {
    json!({"step": "material", "input": {"machine_key_id": replay.key_id},
        "raw_reply": reply, "exit": exit})
}

/// Connected Devices is in `account`.
pub(super) fn joined_in(replay: &PairReplay, account: &str) -> Value {
    material_step(replay, 3, &REFUSAL.replace(REFUSAL_ACCOUNT, account))
}

/// A computer that removed itself from `account`: its saved key is the one that the
/// service has retired, and the recorded computer's key is the next one.
pub(super) fn removed_from(account: &str) -> PairReplay {
    let replay = with_two_keys(SECOND_KEY_ID);
    let old = SigningKey::from_bytes(&[0x42; 32]);
    Machine {
        account: account.into(),
        key_id: Some("01BX5ZZKBKACTAV9WEVGEMMVRZ".into()),
        public_key_hex: hex(old.verifying_key().as_bytes()),
        label: "Old name".into(),
        vault_key_id: Some(MACHINE_KEY_ID.into()),
        enrollment_jti: None,
        signin_method: Some("github".into()),
    }
    .save(&replay.run.paths.machine)
    .unwrap();
    replay
}

pub(super) fn key_is_revoked() -> Step {
    Step::new("POST", "/v1/machine/token/challenge", Value::Null).refusal(401, "machine_revoked")
}

/// The request that registers the account key, answered with `reply`.
pub(super) fn keys_step(replay: &PairReplay, reply: Value) -> Step {
    let public = s(&replay.replay.computer()["device"], "machine_ed25519_hex").to_owned();
    let label = s(replay.replay.computer(), "name").to_owned();
    let completed = replay.replay.completed();
    Step::new("POST", KEYS, reply).expect(move |request| {
        let body = request.body();
        standin::exactly(
            body,
            &[
                "attestation",
                "ed25519_pubkey_hex",
                "label",
                "replaces",
                "sig_hex",
            ],
        );
        assert_eq!(body["ed25519_pubkey_hex"], public);
        assert_eq!(body["label"], label);
        assert_eq!(body["attestation"], completed.attestation.as_str());
        assert_eq!(request.bearer(), Some(completed.authorization.as_str()));
    })
}

pub(super) fn key_added() -> Value {
    json!({"key_id": NEW_KEY_ID, "created_at_ms": 1_800_000_000_000_u64})
}

fn recorded(name: &str, base: &str) -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/login-pair-account-key-v1")
        .join(name);
    let lines = fs::read_to_string(path).unwrap();
    lines
        .lines()
        .map(|line| {
            serde_json::from_str(&line.replace("https://account.cortexkit.io", base)).unwrap()
        })
        .collect()
}

/// Every step that Connected Devices was asked for, also those whose failure is ignored.
pub(super) fn callosum_calls(replay: &PairReplay) -> Vec<Value> {
    fs::read_to_string(replay.run._dir.path().join("callosum-called"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn assert_only_material_was_asked(replay: &PairReplay) {
    assert_eq!(
        callosum_calls(replay),
        [json!(["callosum", "join", "material"])]
    );
}

/// Connected Devices is in `account` before the sign-in, and in `later` when the key is added.
/// It joined by itself, which only its answer to `material` says.
fn joined_and_still(replay: &PairReplay, account: &str, later: &str) -> Vec<Value> {
    vec![
        joined_in(replay, account),
        join_state(json!({"state": "none"})),
        joined_in(replay, later),
    ]
}

fn paths(server: &StandIn) -> Vec<String> {
    let requests = server.requests();
    requests.into_iter().map(|request| request.path).collect()
}

/// Runs `--pair --json` through the browser step and compares its recorded lines.
fn run_json(replay: &PairReplay, fresh: &Fresh, script: Vec<Value>, lines: &str, exit: i32) {
    let mut lines = recorded(lines, &fresh.server.base);
    let after_the_sign_in = lines.split_off(2);
    // `hand_back` checks the link and the wait against these same values.
    assert_eq!(
        lines,
        [
            json!({"event": "link", "url": approval_url(&fresh.server.base, &fresh.flow_id, &fresh.open_token),
                "comparison_phrase": PHRASE, "sensitive": true}),
            json!({"event": "waiting", "for": "sign_in"}),
        ]
    );
    let command = replay.command(&fresh.server.base, script, Some(GITHUB_LOGIN));
    let mut stream = replay.stream(command);
    fresh.hand_back(&stream);
    stream.finish(after_the_sign_in, exit);
    replay.finish_script();
}

fn assert_key_added(replay: &PairReplay) {
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    assert_eq!(machine.account, ACCOUNT);
    assert_eq!(machine.key_id.as_deref(), Some(NEW_KEY_ID));
    assert_eq!(machine.vault_key_id.as_deref(), Some(replay.key_id));
    assert!(!replay.run.paths.enrollment.exists());
    assert!(!replay.run.registration.exists());
    let calls = callosum_calls(replay);
    let steps: Vec<_> = calls.iter().map(|call| s_at(call, 2)).collect();
    assert_eq!(steps, ["material", "status", "material"]);
}

pub(super) fn s_at(call: &Value, index: usize) -> &str {
    call[index].as_str().unwrap()
}

/// The approval can take two days. Connected Devices can leave the account in that time, or
/// join another one, and then the run must not say that both halves are there. Without an answer
/// nobody knows it.
#[test]
fn connected_devices_that_left_before_the_end_is_noticed() {
    let elsewhere = "01K00000000000000000000F99";
    for (last, code, message, exit) in [
        ("elsewhere", "connected_devices_refused", ELSEWHERE, 3),
        ("gone", "connected_devices_refused", OTHER_HALF_MISSING, 3),
        ("silent", "connected_devices_unavailable", NOT_AVAILABLE, 4),
    ] {
        let replay = removed_from(ACCOUNT);
        let pending = json!({"status": "pending", "enrollment": waiting_view(&replay, "pending"),
            "enrollment_token": "key.token", "retry_after_s": 1});
        let mut later = vec![keys_step(&replay, pending)];
        later.extend(key_collected(&replay));
        let earlier = vec![key_is_revoked()];
        let fresh = Fresh::build_mode(&replay, earlier, true, later, ACCOUNT, REDIRECT);
        let mut script = joined_and_still(&replay, ACCOUNT, elsewhere);
        match last {
            "gone" => {
                script.pop();
                script.extend([replay.material("https://rdv.cortexkit.io"), cancel()]);
            }
            "silent" => {
                script.truncate(1);
                script.push(join_error(
                    "status",
                    Value::Null,
                    4,
                    "not_running",
                    "not running",
                ));
            }
            _ => {}
        }
        let command = replay.command(&fresh.server.base, script, Some(GITHUB_LOGIN));
        let mut stream = replay.stream(without_a_usable_temp_folder(command));
        fresh.hand_back(&stream);
        let line = refused(code, message);
        let expected = if last == "silent" {
            caused(line, "connected_devices_unavailable", "wait", None)
        } else {
            line
        };
        stream.finish(vec![expected], exit);
        replay.finish_script();
        fresh.server.finish();
        // The account key was added all the same, and stays.
        let machine = Machine::load(&replay.run.paths.machine).unwrap();
        assert_eq!(machine.key_id.as_deref(), Some(NEW_KEY_ID));
    }
}

/// Keeps what a person would read.
#[derive(Default)]
struct Shown(Mutex<Vec<String>>);

impl Confirmer for Shown {
    fn interactive(&self) -> bool {
        false
    }
    fn show(&self, line: &str) -> Result<(), machine::Error> {
        self.0.lock().unwrap().push(line.into());
        Ok(())
    }
    fn prompt(&self, question: &str) -> Result<String, machine::Error> {
        panic!("the account is named already: {question}")
    }
}

/// How an enrollment without --pair ended that the service answered with `answers`, the waits
/// before its repeat, which take no time here, and what it said.
async fn enrolls(
    replay: &PairReplay,
    answers: Vec<Step>,
) -> (Result<(), machine::Error>, Vec<Duration>, String) {
    enrolls_with(replay, answers, crate::VectorSigner(replay.key())).await
}

async fn enrolls_with(
    replay: &PairReplay,
    answers: Vec<Step>,
    signer: impl MachineSigner,
) -> (Result<(), machine::Error>, Vec<Duration>, String) {
    let fresh = Fresh::build_plain(replay, vec![], answers);
    let client = fresh.server.client();
    let public = s(&replay.replay.computer()["device"], "machine_ed25519_hex");
    let label = s(replay.replay.computer(), "name");
    let start: machine::Start = client
        .post(
            START,
            &json!({"method": "github", "ed25519_pubkey_hex": public, "label": label,
                "replaces": null, "platform": test_platform(), "handoff_mode": "paste"}),
        )
        .await
        .unwrap();
    let shown = Shown::default();
    let waits = Mutex::new(vec![]);
    let result = machine::enroll_with_wait(
        &client,
        &signer,
        public,
        label,
        &start,
        &machine::HandBack::unproven(fresh.completion_code.clone().into()),
        &replay.run.paths,
        &Confirmation {
            confirmer: &shown,
            expected_account: Some(ACCOUNT),
            previous_account: None,
            expected_method: None,
            connected_devices_account: None,
            recorded_account: None,
            for_app: false,
            shared_permissions: None,
        },
        |delay| {
            waits.lock().unwrap().push(delay);
            std::future::ready(())
        },
    )
    .await;
    fresh.server.finish();
    let said = shown.0.into_inner().unwrap().join("\n");
    (result.map(|_| ()), waits.into_inner().unwrap(), said)
}

/// A vault that signs only so many times.
struct SignsOnly(Cell<u32>, crate::VectorSigner);

impl MachineSigner for SignsOnly {
    fn public_key(&self) -> Result<String, machine::Error> {
        self.1.public_key()
    }
    fn sign(&self, payload: &[u8]) -> Result<Signature, machine::Error> {
        let left = self.0.get();
        self.0
            .set(left.checked_sub(1).ok_or(machine::Error::Vault)?);
        self.1.sign(payload)
    }
}

/// The vault signs the end of the sign-in, and then not the request for the account key. No
/// request goes out, so nothing may say that one is unfinished.
#[tokio::test]
async fn a_missing_signature_leaves_no_unfinished_request() {
    let replay = PairReplay::new();
    let signer = SignsOnly(Cell::new(1), crate::VectorSigner(replay.key()));
    let (result, _, _) = enrolls_with(&replay, vec![], signer).await;
    assert!(matches!(result, Err(machine::Error::Vault)));
    assert!(!replay.run.paths.machine.exists());
}

fn not_prepared(replay: &PairReplay, retry_after: &str) -> Step {
    keys_step(replay, Value::Null)
        .refusal(503, "approval_unavailable")
        .header("Retry-After", retry_after)
}

#[tokio::test]
async fn an_account_that_is_being_prepared_is_asked_again_after_the_wait_that_it_names() {
    for (seconds, said) in [(1_u64, "in 1 second."), (37, "in 37 seconds.")] {
        let replay = PairReplay::new();
        let answers = vec![
            not_prepared(&replay, &seconds.to_string()),
            keys_step(&replay, key_added()),
        ];
        let (result, waits, shown) = enrolls(&replay, answers).await;
        result.unwrap();
        assert_eq!(waits, [Duration::from_secs(seconds)]);
        assert!(shown.contains(said), "{shown}");
    }

    // The service takes this sign-in for five minutes only. Whoever waits longer signs in anew,
    // and is told how long to wait. The account may have the key by then.
    let replay = PairReplay::new();
    let (result, waits, shown) = enrolls(&replay, vec![not_prepared(&replay, "300")]).await;
    let error = result.unwrap_err();
    assert_eq!(Pause::from_error(&error), Some(Pause(300)));
    assert!(waits.is_empty());
    assert!(!shown.contains("Retrying"), "{shown}");
    assert!(recovery_is_saved(&replay));
    // The wait is told beside the error, which names no other time.
    assert!(!error.to_string().contains("in a minute"), "{error}");

    // Without the header, the wait in the body counts. It decides about the repeat, too.
    let named_in_body = |replay: &PairReplay, seconds: u64| {
        let body = json!({"error": "approval_unavailable", "retry_after_s": seconds});
        keys_step(replay, body).status(503)
    };
    let replay = PairReplay::new();
    let answers = vec![named_in_body(&replay, 37), keys_step(&replay, key_added())];
    let (result, waits, _) = enrolls(&replay, answers).await;
    result.unwrap();
    assert_eq!(waits, [Duration::from_secs(37)]);
    let replay = PairReplay::new();
    let (result, waits, _) = enrolls(&replay, vec![named_in_body(&replay, 300)]).await;
    assert_eq!(Pause::from_error(&result.unwrap_err()), Some(Pause(300)));
    assert!(waits.is_empty());
}

fn recovery_is_saved(replay: &PairReplay) -> bool {
    let machine = Machine::load(&replay.run.paths.machine).unwrap();
    machine.enrollment_jti.is_some()
}

/// The service tells of a deletion that waits before it looks for an earlier request. So this
/// proves nothing about a request that was sent before, and everything about the first one.
#[tokio::test]
async fn a_waiting_deletion_ends_an_enrollment_but_not_a_request_that_may_have_arrived() {
    for repeated in [true, false] {
        let replay = PairReplay::new();
        let mut answers =
            vec![keys_step(&replay, Value::Null).refusal(409, "account_deletion_pending")];
        if repeated {
            answers.insert(0, not_prepared(&replay, "1"));
        }
        let (result, _, _) = enrolls(&replay, answers).await;
        assert_eq!(
            deletion::TerminalRefusal::from_error(&result.unwrap_err()),
            Some(deletion::TerminalRefusal::Pending)
        );
        assert_eq!(recovery_is_saved(&replay), repeated);
    }
}

#[test]
fn a_computer_that_removed_only_its_account_key_gets_a_new_one() {
    let replay = removed_from(ACCOUNT);
    let fresh = Fresh::build_mode(
        &replay,
        vec![key_is_revoked()],
        true,
        vec![keys_step(&replay, key_added())],
        ACCOUNT,
        REDIRECT,
    );
    let script = joined_and_still(&replay, ACCOUNT, ACCOUNT);
    run_json(&replay, &fresh, script, "joined.jsonl", 0);
    fresh.server.finish();
    assert_key_added(&replay);
}

/// The view of the request for the account key alone.
pub(super) fn waiting_view(replay: &PairReplay, state: &str) -> Value {
    let public = s(&replay.replay.computer()["device"], "machine_ed25519_hex");
    let mut view = standin::machine_enrollment(standin::ENROLLMENT_ID, public, state);
    view["account"] = json!(ACCOUNT);
    view["device_id"] = json!(NEW_KEY_ID);
    view["device_name"] = replay.replay.computer()["name"].clone();
    view["platform"] = json!(test_platform());
    view
}

#[test]
fn the_account_key_can_wait_for_approval() {
    let replay = removed_from(ACCOUNT);
    let pending = json!({"status": "pending", "enrollment": waiting_view(&replay, "pending"),
        "enrollment_token": "key.token", "retry_after_s": 1});
    let mut later = vec![keys_step(&replay, pending), key_poll(&replay, "pending")];
    later.extend(key_collected(&replay));
    let earlier = vec![key_is_revoked()];
    let fresh = Fresh::build_mode(&replay, earlier, true, later, ACCOUNT, REDIRECT);
    let script = joined_and_still(&replay, ACCOUNT, ACCOUNT);
    run_json(&replay, &fresh, script, "waiting-for-approval.jsonl", 0);
    fresh.server.finish();
    assert_key_added(&replay);
}

fn key_poll(replay: &PairReplay, state: &str) -> Step {
    Step::new(
        "GET",
        format!("/v1/machine/enrollments/{}", standin::ENROLLMENT_ID),
        json!({"enrollment": waiting_view(replay, state), "retry_after_s": 1}),
    )
    .expect(|request| assert_eq!(request.bearer(), Some("key.token")))
}

/// The request for the account key alone was approved, and this computer gets its key.
fn key_collected(replay: &PairReplay) -> [Step; 3] {
    let public = s(&replay.replay.computer()["device"], "machine_ed25519_hex").to_owned();
    let id = standin::ENROLLMENT_ID;
    let route = format!("/v1/machine/enrollments/{id}");
    let expires = (machine::now_ms() + 120_000).to_string();
    let fingerprint = standin::fingerprint(&public);
    let transcript = format!(
        "cortexkit-machine-collect|v1|account.cortexkit.io|{ACCOUNT}|0|{id}|1|1|2|{fingerprint}|{}|{}|{expires}",
        standin::CHALLENGE_ID, standin::NONCE
    );
    let signature = hex(&replay.key().sign(transcript.as_bytes()).to_bytes());
    [
        key_poll(replay, "active"),
        Step::new(
            "POST",
            format!("{route}/proof/challenge"),
            json!({"purpose": "collect", "challenge_id": standin::CHALLENGE_ID,
                "nonce": standin::NONCE, "expires_at_ms": expires, "account": ACCOUNT,
                "lifecycle_generation": "0", "enrollment_id": id, "enrollment_version": "1",
                "target_approval_generation": "1", "owner_generation": "2",
                "target_roster": "machine", "target_device_id": NEW_KEY_ID,
                "target_approval_fingerprint": fingerprint, "ed25519_pubkey_hex": public,
                "transcript": transcript}),
        ),
        Step::new(
            "POST",
            format!("{route}/collect"),
            json!({"status": "active", "enrollment_id": id, "key_id": NEW_KEY_ID,
                "created_at_ms": 1_800_000_000_000_u64}),
        )
        .expect(move |request| assert_eq!(request.body()["sig_hex"], signature)),
    ]
}

/// The sign-in names its account before this computer signs anything, so the run ends there:
/// not even the completion is asked for, and what was saved stays as it was.
#[test]
fn a_sign_in_to_another_account_registers_and_saves_nothing() {
    for saved in [true, false] {
        let (replay, earlier) = if saved {
            (removed_from(ACCOUNT), vec![key_is_revoked()])
        } else {
            (with_two_keys(MACHINE_KEY_ID), vec![])
        };
        let before = fs::read(&replay.run.paths.machine).ok();
        assert_eq!(before.is_some(), saved);
        let mut expected: Vec<_> = earlier.iter().map(|step| step.path.clone()).collect();
        expected.extend([START.into(), "/v1/machine/complete/challenge".into()]);
        let fresh = Fresh::build_mode(&replay, earlier, false, vec![], ACCOUNT, REDIRECT);
        let refusal = material_step(&replay, 3, REFUSAL);
        run_json(&replay, &fresh, vec![refusal], "another-account.jsonl", 3);
        assert_eq!(paths(&fresh.server), expected);
        fresh.server.finish();
        assert_eq!(fs::read(&replay.run.paths.machine).ok(), before);
        assert!(!replay.run.paths.enrollment.exists());
        assert!(!replay.run.registration.exists());
        assert_only_material_was_asked(&replay);
    }
}

/// `--account` decides where to sign in, and Connected Devices' account never replaces it.
#[test]
fn the_account_of_connected_devices_does_not_stand_in_for_the_persons_choice() {
    let replay = with_two_keys(MACHINE_KEY_ID);
    let fresh = Fresh::build_mode(&replay, vec![], false, vec![], ACCOUNT, REDIRECT);
    let script = vec![joined_in(&replay, ACCOUNT)];
    let another = Some("01K00000000000000000000F99");
    let mut stream = replay.stream(replay.command(&fresh.server.base, script, another));
    fresh.hand_back(&stream);
    let line = stream.lines.recv_timeout(Duration::from_secs(10)).unwrap();
    let line: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(line["code"], "account_mismatch");
    stream.finish(vec![], 1);
    fresh.server.finish();
    assert!(!replay.run.paths.machine.exists());

    // Without a choice nothing starts, so Connected Devices isn't even asked.
    let replay = with_two_keys(MACHINE_KEY_ID);
    let server = StandIn::new(vec![]);
    replay
        .stream(replay.command(&server.base, vec![], None))
        .finish(
            vec![refused(
                "needs_account",
                &machine::Error::NeedsAccount.to_string(),
            )],
            1,
        );
    replay.finish_script();
    server.finish();
    assert!(!replay.run.paths.machine.exists());
}

/// A run that ends with Connected Devices' answer to the first step, `ck callosum join
/// material`: nothing is sent or saved, and Connected Devices is asked for nothing more.
fn ends_at_material(replay: &PairReplay, material: Value, expected: Vec<Value>, exit: i32) {
    let server = StandIn::new(vec![]);
    let named = replay.app_input.is_none().then_some(ACCOUNT);
    replay
        .stream(replay.command(&server.base, vec![material], named))
        .finish(expected, exit);
    replay.finish_script();
    assert!(server.requests().is_empty());
    server.finish();
    assert!(!replay.run.paths.machine.exists());
    assert_only_material_was_asked(replay);
}

#[test]
fn without_a_valid_account_the_run_stops_and_names_the_other_command() {
    let mut details = vec![json!({"reason": "already_joined"})];
    for account in [
        json!(null),
        json!(7),
        json!([ACCOUNT]),
        json!(""),
        json!(ACCOUNT.to_lowercase()),
        json!(&ACCOUNT[1..]),
        json!(format!("{ACCOUNT} ")),
        json!(format!("8{}", &ACCOUNT[1..])),
    ] {
        details.push(json!({"reason": "already_joined", "account_id": account}));
    }
    for detail in details {
        let refusal = json!({"error": {"code": "fed_join_refused",
            "message": "this computer has already joined an account", "detail": detail}});
        let replay = PairReplay::new();
        let material = material_step(&replay, 3, &refusal.to_string());
        ends_at_material(&replay, material, recorded("no-account-named.jsonl", ""), 3);
    }
    assert_eq!(
        recorded("no-account-named.jsonl", ""),
        [refused("connected_devices_refused", NO_ACCOUNT_NAMED)]
    );
}

#[test]
fn an_apps_sign_in_still_stops() {
    let mut replay = PairReplay::new();
    replay.app_input = Some(app_line(ACCOUNT, ACCOUNT));
    let material = joined_in(&replay, ACCOUNT);
    let expected = vec![refused("connected_devices_refused", NO_ACCOUNT_NAMED)];
    ends_at_material(&replay, material, expected, 3);
}

/// Only `already_joined` as a refusal says that the other half is there. `already_waiting`
/// goes on in its own way: a_join_without_its_account_half_is_dropped_and_the_new_sign_in_starts.
#[test]
fn every_other_answer_of_connected_devices_ends_the_run_also_with_an_account() {
    let joined = REFUSAL.replace(REFUSAL_ACCOUNT, ACCOUNT);
    for (exit, reason, code) in [
        (3, "already_active", "connected_devices_refused"),
        (3, "no_machine_key", "connected_devices_refused"),
        (4, "already_joined", "connected_devices_unavailable"),
    ] {
        let replay = PairReplay::new();
        let server = StandIn::new(vec![]);
        let refusal = joined.replace(r#""already_joined""#, &format!("{reason:?}"));
        let script = vec![material_step(&replay, exit, &refusal)];
        let output = replay
            .command(&server.base, script, Some(ACCOUNT))
            .output()
            .unwrap();
        let line: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(line["code"], code, "{reason}");
        assert!(
            s(&line, "message").contains(&format!("({reason})")),
            "{line}"
        );
        assert_eq!(output.status.code(), Some(exit), "{reason}");
        assert!(server.requests().is_empty());
        server.finish();
        assert_only_material_was_asked(&replay);
    }
}

/// A retired key needs a second sign-in, which adds only the account key as well.
#[test]
fn a_retired_key_is_replaced_without_asking_connected_devices_again() {
    let replay = with_two_keys(MACHINE_KEY_ID);
    let later = vec![
        Step::new("POST", KEYS, Value::Null).refusal(409, "key_retired"),
        Step::new("POST", START, Value::Null).refusal(503, "authentication_unavailable"),
    ];
    let fresh = Fresh::build_mode(&replay, vec![], true, later, ACCOUNT, REDIRECT);
    let script = vec![joined_in(&replay, ACCOUNT)];
    let mut stream = replay.stream(replay.command(&fresh.server.base, script, Some(ACCOUNT)));
    fresh.hand_back(&stream);
    let line = stream.lines.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(line.contains("[authentication_unavailable]"), "{line}");
    stream.finish(vec![], 1);
    let requests = fresh.server.requests();
    let starts: Vec<_> = requests.iter().filter(|r| r.path == START).collect();
    assert_eq!(starts.len(), 2);
    for start in &starts {
        assert_eq!(start.body().get("pair"), None);
    }
    assert_ne!(
        starts[0].body()["ed25519_pubkey_hex"],
        starts[1].body()["ed25519_pubkey_hex"]
    );
    fresh.server.finish();
    assert_only_material_was_asked(&replay);
    assert_eq!(vault_keys(&replay), json!([MACHINE_KEY_ID, SECOND_KEY_ID]));
}

/// `login --pair` for a person who chooses the link and GitHub, then pastes the completion
/// code.
pub(super) fn run_for_a_person(replay: &PairReplay, fresh: &Fresh, script: Vec<Value>) -> Output {
    fs::write(replay.script_path(), json!(script).to_string()).unwrap();
    let mut child = replay
        .cli(&fresh.server.base)
        .args(["login", "--pair", "--account", ACCOUNT])
        .env(
            "CK_ACCOUNT_TEST_SYSTEM_NAME",
            s(replay.replay.computer(), "name"),
        )
        .env("CK_BIN", &replay.ck)
        .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
        .env("DISPLAY", ":0")
        .env(
            "CK_ACCOUNT_TEST_BROWSER_LOG",
            replay.run._dir.path().join("browser.log"),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    write!(stdin, "2\n1\n{}\n", fresh.completion_code).unwrap();
    drop(stdin);
    let output = finished(child);
    let left = fs::read_to_string(replay.script_path()).unwrap();
    assert!(
        left == "[]",
        "unconsumed helper steps, exit {}",
        output.status
    );
    output
}

/// This program shows nothing of what the vault prints, so the vault must not get the person's
/// next answer. Here the first thing to read is the completion code, and the stand-in vault
/// fails if its grant reads anything.
#[test]
fn the_vault_is_announced_and_never_reads_the_persons_input() {
    let mut replay = with_two_keys(MACHINE_KEY_ID);
    replay.active = true;
    let asked = Asked {
        pair: true,
        paste: true,
    };
    let later = join_steps(&replay);
    let fresh = Fresh::build_mode(&replay, vec![], true, later, ACCOUNT, asked);
    let script = json!([
        replay.material(&fresh.server.base),
        no_copy(),
        replay.proofs(),
        replay.adopt(),
        replay.status("active"),
    ]);
    fs::write(replay.script_path(), script.to_string()).unwrap();
    let mut child = replay
        .cli(&fresh.server.base)
        .args(["login", "--pair", "--account", ACCOUNT])
        .args(["--method", "github", "--paste", "--no-browser"])
        .env(
            "CK_ACCOUNT_TEST_SYSTEM_NAME",
            s(replay.replay.computer(), "name"),
        )
        .env("CK_BIN", &replay.ck)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{}", fresh.completion_code).unwrap();
    drop(stdin);
    let output = finished(child);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let told = stdout.find("in its own window on this computer's screen");
    assert!(
        told.is_some() && told < stdout.find("Your code:"),
        "{stdout}"
    );
    fresh.server.finish();
}

/// Making this computer's key is the first thing that the vault can ask about, also without
/// --pair. This vault makes no key that can be used, so the runs end right after it was asked.
#[test]
fn the_vault_is_announced_before_it_makes_a_key() {
    let announced = |output: &Output| {
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let notice = "The Credential Vault may now ask you to confirm";
        stdout.matches(notice).count()
    };
    let mut replay = PairReplay::new();
    let root = replay.run._dir.path();
    let config = json!({"mode": "pair-login", "metadata": "no key"});
    replay.ck = platform::native_vault(root, config);
    fs::write(root.join("key-present"), "[]").unwrap();
    let server = StandIn::new(vec![]);
    let output = run_in_terminal(&replay, &server.base, vec![], "2\n1\n");
    assert_eq!(announced(&output), 1, "{output:?}");
    let output = plain_login(&replay, &server.base, "");
    assert_eq!(announced(&output), 1, "{output:?}");

    // A program gets only its own lines.
    Stream::start(&mut replay.command(&server.base, vec![], Some(ACCOUNT))).finish(
        vec![refused("vault_error", &machine::Error::Vault.to_string())],
        1,
    );
    server.finish();
}

#[test]
fn a_person_reads_what_is_added_before_signing_in() {
    for same_account in [true, false] {
        let replay = removed_from(ACCOUNT);
        let earlier = vec![key_is_revoked()];
        let later = if same_account {
            vec![keys_step(&replay, key_added())]
        } else {
            vec![]
        };
        let fresh = Fresh::build_mode(&replay, earlier, same_account, later, ACCOUNT, PASTE);
        let script = if same_account {
            let mut steps = joined_and_still(&replay, ACCOUNT, ACCOUNT);
            steps[1]["with_waiting_date"] = json!(true);
            steps
        } else {
            vec![material_step(&replay, 3, REFUSAL)]
        };
        let output = run_for_a_person(&replay, &fresh, script);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(stdout.matches(ONLY_ITS_KEY).count(), 1, "{stdout}");
        assert!(
            stdout.find(ONLY_ITS_KEY) < stdout.find("Your code:"),
            "{stdout}"
        );
        assert!(!stdout.contains(BACK), "{stdout}");
        if same_account {
            assert_eq!(output.status.code(), Some(0), "{stderr}");
            assert!(stdout.contains(&format!("Machine enrolled for account {ACCOUNT}.")));
            assert_key_added(&replay);
        } else {
            assert_eq!(output.status.code(), Some(3), "{stderr}");
            assert!(stderr.contains(ELSEWHERE), "{stderr}");
        }
        for text in [&stdout, &stderr] {
            assert!(!text.contains(REFUSAL_ACCOUNT), "{text}");
        }
        fresh.server.finish();
    }
}

/// A removed computer has to be paired anew with the others. That is said only if this
/// computer knows that it was in this very account before.
#[test]
fn a_computer_that_is_back_with_both_halves_is_told_to_pair_again() {
    for (before, told) in [
        (Some(ACCOUNT), true),
        (Some("01K00000000000000000000F99"), false),
        (None, false),
    ] {
        let (mut replay, earlier) = match before {
            Some(account) => (removed_from(account), vec![key_is_revoked()]),
            None => (with_two_keys(MACHINE_KEY_ID), vec![]),
        };
        replay.active = true;
        let asked = Asked {
            pair: true,
            paste: true,
        };
        let later = join_steps(&replay);
        let fresh = Fresh::build_mode(&replay, earlier, true, later, ACCOUNT, asked);
        let script = vec![
            replay.material(&fresh.server.base),
            no_copy(),
            replay.proofs(),
            replay.adopt(),
            replay.status("active"),
        ];
        let output = run_for_a_person(&replay, &fresh, script);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
        assert_eq!(stdout.trim_end().ends_with(BACK), told, "{stdout}");
        assert_eq!(stdout.contains(BACK), told, "{stdout}");
        assert!(!stdout.contains(ONLY_ITS_KEY), "{stdout}");
        fresh.server.finish();
    }
}

/// A fresh start of CortexKit moves the vault away, but not the files of this command. They then
/// name a key that nobody has any more, of an account that this computer was in, of a request
/// that waits, or of one that got no answer. With a restored vault, another key can have the same
/// id.
#[test]
fn a_computer_whose_key_went_with_its_vault_signs_in_with_a_new_one() {
    const LOST: &str = "This computer's account key isn't in the Credential Vault any more, for example after a fresh start of CortexKit or with a restored vault.";
    const THIRD_KEY_ID: &str = "signing:ck-account-machine:3";
    for (was_in, waits, restored) in [
        (true, false, false),
        (true, false, true),
        (false, true, false),
        (false, true, true),
        (false, false, false),
        (false, false, true),
    ] {
        let mut replay = removed_from(ACCOUNT);
        replay.active = true;
        let root = replay.run._dir.path().to_owned();
        let config = root.join("native-vault.json");
        let mut vault: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        vault["only_its_keys"] = json!(true);
        let mut keys = json!([]);
        if restored {
            // Only the recorded computer's key can sign in, so it gets the number that has to be
            // the new one: the restored vault has two.
            vault["seeds"][THIRD_KEY_ID] = vault["seeds"][SECOND_KEY_ID].take();
            vault["seeds"][SECOND_KEY_ID] = json!("44".repeat(32));
            vault["seeds"][MACHINE_KEY_ID] = json!("43".repeat(32));
            keys = json!([MACHINE_KEY_ID, SECOND_KEY_ID]);
            replay.key_id = THIRD_KEY_ID;
        }
        fs::write(&config, vault.to_string()).unwrap();
        fs::write(root.join("key-present"), keys.to_string()).unwrap();

        let asked = Asked {
            pair: true,
            paste: true,
        };
        // The account still knows the old key, so it asks `login` for a signature. `status`
        // looks at the key first.
        let earlier = if was_in {
            let [ask, _] = key_works("01BX5ZZKBKACTAV9WEVGEMMVRZ");
            vec![ask]
        } else if waits {
            // Before replacing the lost key, login reads the request to check whether the
            // account it was meant to join still exists.
            vec![replay.pending_poll()]
        } else {
            vec![]
        };
        let later = join_steps(&replay);
        let fresh = Fresh::build_mode(&replay, earlier, true, later, ACCOUNT, asked);
        if was_in {
            let status = replay
                .cli(&fresh.server.base)
                .args(["status", "--json"])
                .output()
                .unwrap();
            let status: Value = serde_json::from_slice(&status.stdout).unwrap();
            let message = s(&status["error"], "message");
            assert!(message.starts_with(LOST), "{status}");
            assert!(
                message.ends_with("run `ck account login --pair`."),
                "{status}"
            );
        } else if waits {
            replay.store_pending(&fresh.server.base);
        } else {
            save_lost_request(&replay, &fresh.server.base, machine::now_ms());
        }
        // The code of a request for Connected Devices alone is of no use for the new key either.
        let saved = super::connect::save_request(&replay, ACCOUNT, "1800000000000");
        let script = vec![
            replay.material(&fresh.server.base),
            no_copy(),
            replay.proofs(),
            replay.adopt(),
            replay.status("active"),
        ];
        let output = run_for_a_person(&replay, &fresh, script);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
        assert_eq!(stdout.matches(LOST).count(), 1, "{stdout}");
        assert_eq!(stdout.contains("Its old entry stays"), was_in, "{stdout}");
        assert_eq!(stdout.contains("and cancel it."), !was_in, "{stdout}");
        assert_eq!(stdout.contains(BACK), was_in, "{stdout}");
        keys.as_array_mut().unwrap().push(json!(replay.key_id));
        assert_eq!(vault_keys(&replay), keys);
        assert_joined(&replay);
        assert!(!saved.exists());
        fresh.server.finish();
    }
}

/// Connected Devices loses the join while the new sign-in waits for it. By then it can have
/// joined in another way, which only its answer to `material` says. The run says the same as one
/// that starts at this point.
#[test]
fn a_new_pair_that_loses_its_join_asks_where_connected_devices_is() {
    let elsewhere = "01K00000000000000000000F99";
    for (joined, last, exit) in [
        (Some(ACCOUNT), done(), 0),
        (
            Some(elsewhere),
            refused("connected_devices_refused", ELSEWHERE),
            3,
        ),
        (
            None,
            refused("connected_devices_refused", OTHER_HALF_MISSING),
            3,
        ),
    ] {
        let mut replay = PairReplay::new();
        replay.active = true;
        let fresh = Fresh::new(&replay, true, join_steps(&replay));
        let none = || join_state(json!({"state": "none"}));
        let mut script = vec![
            replay.material(&fresh.server.base),
            no_copy(),
            replay.proofs(),
            replay.adopt(),
            replay.status("pending"),
            none(),
            none(),
        ];
        match joined {
            Some(account) => script.push(joined_in(&replay, account)),
            None => script.extend([replay.material("https://rdv.cortexkit.io"), cancel()]),
        }
        let command = replay.command(&fresh.server.base, script, Some(ACCOUNT));
        let mut stream = replay.stream(without_a_usable_temp_folder(command));
        fresh.hand_back(&stream);
        stream.finish(vec![last], exit);
        replay.finish_script();
        fresh.server.finish();
        // The account key stays, whatever Connected Devices says.
        let machine = Machine::load(&replay.run.paths.machine).unwrap();
        assert!(machine.key_id.is_some());
        assert!(!replay.run.paths.enrollment.exists());
    }
}

#[test]
fn the_recorded_lines_match_their_checksums() {
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/login-pair-account-key-v1");
    let sums = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    let mut pinned = Vec::new();
    for line in sums.lines() {
        let (expected, name) = line.split_once("  ").unwrap();
        let bytes = fs::read(dir.join(name)).unwrap();
        assert_eq!(expected, hex(&Sha256::digest(bytes)), "{name}");
        pinned.push(name);
    }
    assert_eq!(
        pinned,
        [
            "README.md",
            "another-account.jsonl",
            "joined.jsonl",
            "no-account-named.jsonl",
            "waiting-for-approval.jsonl"
        ]
    );
    assert!(recorded("another-account.jsonl", "")
        .contains(&refused("connected_devices_refused", ELSEWHERE)));
}

/// The advice for a computer that joined with GitHub and whose temporary folder has a name too
/// long for the message.
pub(super) const OTHER_HALF_MISSING: &str = "This computer is in your account, but its Connected Devices isn't. To sign it in, run `ck account human-token` with `--method github`, and with new files after `--output` and `--signin-context-output`, both in a new private folder in your own temporary folder. Sign in to the same account. Within 5 minutes, run `ck callosum enroll` with the first file after `--account-file` and the second after `--signin-context-file`. Then delete the folder: its files can sign in as you.";

/// The advice otherwise names a new folder, with another name in every run.
pub(super) fn without_a_usable_temp_folder(
    mut command: std::process::Command,
) -> std::process::Command {
    for name in ["TMPDIR", "TMP", "TEMP"] {
        let long = std::env::temp_dir().join("x".repeat(200));
        command.env(name, long);
    }
    command
}

const NOT_AVAILABLE: &str =
    "Connected Devices is not available right now (not_running): Connected Devices is not running.";

/// The account accepts this computer's key.
pub(super) fn key_works(key_id: &str) -> [Step; 2] {
    let challenge = json!({"purpose": "worker_token", "account": ACCOUNT, "key_id": key_id,
        "aud": machine::ACCOUNT_AUD});
    let challenge = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(challenge.to_string()),
        URL_SAFE_NO_PAD.encode([2; 32])
    );
    [
        Step::new(
            "POST",
            "/v1/machine/token/challenge",
            json!({"challenge": challenge, "expires_at_ms": machine::now_ms() + 60_000}),
        ),
        Step::new(
            "POST",
            "/v1/machine/token",
            json!({"jwt": "worker.account.jwt"}),
        ),
    ]
}

/// A computer that `ck account login` without --pair has added to the account.
pub(super) fn with_the_account_key(replay: &PairReplay) {
    Machine {
        account: ACCOUNT.into(),
        key_id: Some(NEW_KEY_ID.into()),
        public_key_hex: s(&replay.replay.computer()["device"], "machine_ed25519_hex").into(),
        label: s(replay.replay.computer(), "name").into(),
        vault_key_id: Some(MACHINE_KEY_ID.into()),
        enrollment_jti: None,
        signin_method: Some("github".into()),
    }
    .save(&replay.run.paths.machine)
    .unwrap();
}

fn join_state(reply: Value) -> Value {
    step("status", Value::Null, reply)
}

/// `done` promises both halves, so Connected Devices is asked before it is printed.
#[test]
fn a_computer_with_only_its_account_key_is_not_done() {
    let elsewhere = "01K00000000000000000000F99";
    let missing = || vec![refused("connected_devices_refused", OTHER_HALF_MISSING)];
    let ended = || join_error("status", Value::Null, 3, "ended", "the join ended");
    let none = || join_state(json!({"state": "none"}));
    let not_joined = |replay: &PairReplay, first: Value| {
        vec![first, replay.material("https://rdv.cortexkit.io"), cancel()]
    };
    let replay = PairReplay::new();
    let nothing = "This computer has no request to go on with. Run `ck account login` to sign in.";
    for (resume, script, expected, exit) in [
        (false, vec![replay.status("active")], vec![done()], 0),
        (true, vec![replay.status("active")], vec![done()], 0),
        // Connected Devices joined by itself, which only its next step says.
        (
            false,
            vec![none(), joined_in(&replay, ACCOUNT)],
            vec![done()],
            0,
        ),
        (false, not_joined(&replay, none()), missing(), 3),
        (false, not_joined(&replay, ended()), missing(), 3),
        (
            true,
            not_joined(&replay, none()),
            vec![caused(
                refused("nothing_to_resume", nothing),
                "nothing_to_resume",
                "not_found",
                None,
            )],
            1,
        ),
        (
            false,
            vec![join_state(json!({"state": "active", "account": elsewhere}))],
            vec![refused("connected_devices_refused", ELSEWHERE)],
            3,
        ),
        (
            false,
            vec![none(), joined_in(&replay, elsewhere)],
            vec![refused("connected_devices_refused", ELSEWHERE)],
            3,
        ),
        (
            false,
            vec![join_error(
                "status",
                Value::Null,
                4,
                "not_running",
                "not running",
            )],
            vec![caused(
                refused("connected_devices_unavailable", NOT_AVAILABLE),
                "connected_devices_unavailable",
                "wait",
                None,
            )],
            4,
        ),
    ] {
        with_the_account_key(&replay);
        let saved = fs::read(&replay.run.paths.machine).unwrap();
        let server = StandIn::new(key_works(NEW_KEY_ID).into());
        let command = replay.command(&server.base, script, None);
        let mut command = without_a_usable_temp_folder(command);
        if resume {
            command.arg("--resume");
        }
        replay.stream(command).finish(expected, exit);
        replay.finish_script();
        server.finish();
        assert_eq!(fs::read(&replay.run.paths.machine).unwrap(), saved);
        assert!(!replay.run.registration.exists());
    }
}

/// The two files can sign in as the person. They go into a new folder of their own, which
/// `ck account human-token` accepts and makes private, never into the current one. The sign-in is
/// the one that this computer joined with.
#[cfg(unix)]
#[test]
fn the_missing_half_is_signed_in_through_a_new_private_folder() {
    use std::os::unix::fs::PermissionsExt;
    let replay = PairReplay::new();
    with_the_account_key(&replay);
    let mut machine = Machine::load(&replay.run.paths.machine).unwrap();
    machine.signin_method = Some("google".into());
    machine.save(&replay.run.paths.machine).unwrap();
    let server = StandIn::new(key_works(NEW_KEY_ID).into());
    let script = vec![
        join_state(json!({"state": "none"})),
        replay.material("https://rdv.cortexkit.io"),
        cancel(),
    ];
    let output = replay
        .command(&server.base, script, None)
        .env("TMPDIR", "/tmp")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let line: Value = serde_json::from_slice(&output.stdout).unwrap();
    let message = s(&line, "message");
    assert!(message.contains("with `--method google`,"), "{message}");
    // Longer messages are cut off.
    assert!(
        message.ends_with("its files can sign in as you."),
        "{message}"
    );
    let (_, rest) = message.split_once("the new folder ").unwrap();
    let folder = Path::new(rest.split_once(". Sign in to").unwrap().0);
    // No shell takes a part of this for a name, and no command in it is ready to be copied.
    for literal in ["$", "%", "<", "human-token --"] {
        assert!(!message.contains(literal), "{message}");
    }
    assert_eq!(folder.parent(), Some(&*fs::canonicalize("/tmp").unwrap()));
    assert!(!folder.exists());
    let files = [folder.join("token"), folder.join("context")];
    cortexkit_account_cli::secret_file::OutputPair::prepare(&files[0], &files[1]).unwrap();
    let mode = fs::metadata(folder).unwrap().permissions().mode();
    fs::remove_dir_all(folder).unwrap();
    assert_eq!(mode & 0o777, 0o700);
    replay.finish_script();
    server.finish();
}

/// The request came from `ck account login` without --pair, and this run finishes it.
#[test]
fn an_account_key_that_waited_is_not_done_without_connected_devices() {
    for joined in [true, false] {
        let replay = PairReplay::new();
        with_the_account_key(&replay);
        let mut steps = vec![
            Step::new("POST", "/v1/machine/token/challenge", Value::Null)
                .refusal(403, "device_pending"),
        ];
        steps.extend(key_collected(&replay));
        let server = StandIn::new(steps);
        save_waiting_key(&replay, &server);
        // An earlier pair request for this key is replaced by now. One that belongs to another
        // account isn't this computer's to clear.
        let machine = Machine::load(&replay.run.paths.machine).unwrap();
        super::start_again::save_lost_request(&replay, &server.base, machine::now_ms());
        machine.save(&replay.run.paths.machine).unwrap();
        let earlier = &replay.run.registration;
        if !joined {
            let mut foreign = enrollment_state::load_registration(earlier)
                .unwrap()
                .unwrap();
            foreign.account = "01K00000000000000000000F99".into();
            enrollment_state::save_registration(earlier, foreign).unwrap();
        }
        let saved = fs::read(earlier).unwrap();
        let none = join_state(json!({"state": "none"}));
        let (script, last, exit) = if joined {
            (vec![none, joined_in(&replay, ACCOUNT)], done(), 0)
        } else {
            let material = replay.material("https://rdv.cortexkit.io");
            let last = refused("connected_devices_refused", OTHER_HALF_MISSING);
            (vec![none, material, cancel()], last, 3)
        };
        let command = replay.command(&server.base, script, None);
        replay
            .stream(without_a_usable_temp_folder(command))
            .finish(vec![super::start_again::resumed(), last], exit);
        replay.finish_script();
        server.finish();
        assert!(!replay.run.paths.enrollment.exists());
        assert_eq!(fs::read(earlier).ok(), (!joined).then_some(saved));
    }
}

/// The request for the account key alone, which this computer waits with.
fn save_waiting_key(replay: &PairReplay, server: &StandIn) {
    let view = waiting_view(replay, "pending");
    enrollment_state::save(
        &replay.run.paths.enrollment,
        &Pending {
            service_origin: Some(server.base.clone()),
            loaded: None,
            write_id: None,
            account: ACCOUNT.into(),
            device_id: s(&view, "enrollment_id").into(),
            target_machine_key_id: Some(NEW_KEY_ID.into()),
            ed25519_pubkey_hex: s(&view, "ed25519_pubkey_hex").into(),
            approval_fingerprint: s(&view, "fingerprint").into(),
            enrollment_token: Zeroizing::new("key.token".into()),
            token_expires_at_ms: None,
            pair: None,
        },
    )
    .unwrap();
}
