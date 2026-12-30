use super::*;
use cortexkit_account_cli::{
    device_transcript::PairApprovalFingerprint,
    enrollment_state::{self, PairPending},
};
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

const TOKEN: &str = "fixture.enrollment.token";
const STATUS: &[&str] = &["status", "--json"];
const ADVICE: &str = "This computer couldn't check that the answer really came from CortexKit. If you're in a company network, try again from another one.";
const UNCHECKED: &str = "untrusted helper text";

struct Rig {
    home: tempfile::TempDir,
    server: StandIn,
    helper: PathBuf,
    machine: Vec<u8>,
    enrollment: Vec<u8>,
}

impl Rig {
    fn new(pair: bool, rounds: Vec<(Step, Option<Value>)>) -> Self {
        let home = temp_state_home();
        let account = home.path().join("cortexkit/account");
        let machine_path = account.join("machine.json");
        let enrollment_path = account.join("enrollment.json");
        let helper_dir = home.path().join("callosum");
        fs::create_dir(&helper_dir).unwrap();
        let mut machine = machine_state();
        machine.key_id = None;
        machine.save(&machine_path).unwrap();

        let log = helper_dir.join("callosum-called");
        let mut replies = Vec::new();
        let mut steps = Vec::new();
        for (step, helper_reply) in rounds {
            let log = log.clone();
            let earlier_calls = replies.len();
            steps.push(step.expect(move |request| {
                assert_eq!(request.bearer(), Some(TOKEN));
                assert_calls(&log, earlier_calls);
            }));
            replies.extend(helper_reply);
        }
        let server = StandIn::new(steps);
        let mut pending = pending_state(TOKEN, None);
        pending.service_origin = Some(server.base.clone());
        if pair {
            pending.approval_fingerprint = pair_fingerprint();
            pending.pair = Some(pair_keys());
        }
        enrollment_state::save(&enrollment_path, &pending).unwrap();
        fs::write(
            helper_dir.join("callosum-steps.json"),
            json!(replies).to_string(),
        )
        .unwrap();
        let helper = platform::native_vault(&helper_dir, json!({"mode": "pair-login"}));
        Self {
            home,
            server,
            helper,
            machine: fs::read(machine_path).unwrap(),
            enrollment: fs::read(enrollment_path).unwrap(),
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(["--base-url", &self.server.base])
            .args(args)
            .env(platform::STATE_ENV, self.home.path())
            .env("CK_AUTH_BIN", self.home.path().join("absent-vault"))
            .env("CK_BIN", &self.helper)
            .output()
            .unwrap()
    }

    fn finish(self, calls: usize) {
        self.server.finish();
        assert_calls(&self.helper.with_file_name("callosum-called"), calls);
        let account = self.home.path().join("cortexkit/account");
        assert_eq!(
            fs::read(account.join("machine.json")).unwrap(),
            self.machine
        );
        assert_eq!(
            fs::read(account.join("enrollment.json")).unwrap(),
            self.enrollment
        );
    }
}

fn assert_calls(log: &Path, expected: usize) {
    if expected == 0 {
        assert!(!log.exists(), "Connected Devices was asked unexpectedly");
    } else {
        assert_eq!(
            fs::read_to_string(log).unwrap(),
            "[\"callosum\", \"join\", \"status\"]\n".repeat(expected)
        );
    }
}

fn pair_keys() -> PairPending {
    let device = |seed| ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
    PairPending {
        x25519_pubkey_hex: hex(device(9).to_montgomery().as_bytes()),
        ed25519_pubkey_hex: hex(device(8).as_bytes()),
        handoff: None,
        vault_collected: false,
        collect_sent: false,
        collected_key_id: None,
        registration_id: None,
    }
}

fn pair_fingerprint() -> String {
    let keys = pair_keys();
    PairApprovalFingerprint::from_public_keys_hex(
        COMPUTER_PUBLIC,
        &keys.x25519_pubkey_hex,
        &keys.ed25519_pubkey_hex,
    )
    .unwrap()
    .to_hex()
}

fn account_step(pair: bool, state: &str) -> Step {
    let mut view = machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, state);
    if pair {
        let keys = pair_keys();
        view["roster"] = json!("pair");
        view["device_id"] = json!(keys.x25519_pubkey_hex);
        view["x25519_pubkey_hex"] = json!(keys.x25519_pubkey_hex);
        view["ed25519_pubkey_hex"] = json!(keys.ed25519_pubkey_hex);
        view["fingerprint"] = json!(pair_fingerprint());
        view["machine"] = json!({
            "key_id": KEY_ID,
            "ed25519_pubkey_hex": COMPUTER_PUBLIC,
        });
    }
    Step::new(
        "GET",
        format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
        json!({"enrollment": view, "retry_after_s": 60}),
    )
}

fn refusal(reason: &str) -> Value {
    json!({"step": "status", "exit": 3, "reply": {"error": {
        "code": "fed_join_refused", "message": UNCHECKED, "detail": {
            "reason": reason, "diagnostic": "untrusted helper detail",
            "enrollment_id": ENROLLMENT_ID, "account_id": ACCOUNT
        }
    }}})
}

fn output_json(output: &Output, exit: i32) -> Value {
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!text.contains(UNCHECKED), "{text}");
    assert!(!text.contains("untrusted helper detail"), "{text}");
    assert!(!text.contains("fed_join_refused"), "{text}");
    serde_json::from_str(text).unwrap()
}

fn assert_no_pair_refusal(joining: &Value) {
    assert!(joining.get("causes").is_none(), "{joining}");
    assert!(joining.get("message").is_none(), "{joining}");
}

fn assert_cause(joining: &Value, code: &str, group: &str) {
    assert_eq!(joining["causes"].as_array().unwrap().len(), 1);
    assert_eq!(joining["causes"][0]["code"], code);
    assert_eq!(joining["causes"][0]["group"], group);
    let catalog =
        cortexkit_causes::CauseList::parse(include_bytes!("../../../../causes-account.json"))
            .unwrap();
    let causes = cortexkit_causes::Causes::from_object(joining).unwrap();
    catalog.allows(causes.first()).unwrap();
}

#[test]
fn joining_pair_refusal_is_current_and_has_recorded_stdout() {
    let active = json!({"step": "status", "exit": 0, "reply": {
        "state": "active", "account": ACCOUNT, "enrollment_id": ENROLLMENT_ID
    }});
    let rig = Rig::new(
        true,
        vec![
            (
                account_step(true, "pending"),
                Some(refusal("account_key_unproven")),
            ),
            (
                account_step(true, "active"),
                Some(refusal("account_key_unproven")),
            ),
            (account_step(true, "active"), Some(active)),
        ],
    );
    for (state, refused, recorded) in [
        (
            "waiting",
            true,
            &include_bytes!("../fixtures/status-joining-refused-v1/waiting-refused.json")[..],
        ),
        (
            "approved",
            true,
            &include_bytes!("../fixtures/status-joining-refused-v1/approved-refused.json")[..],
        ),
        (
            "approved",
            false,
            &include_bytes!("../fixtures/status-joining-refused-v1/approved.json")[..],
        ),
    ] {
        let output = rig.run(STATUS);
        let report = output_json(&output, 0);
        let joining = &report["joining"];
        assert_eq!(joining["state"], state, "{report}");
        if refused {
            assert_cause(joining, "account_key_unproven", "connection");
            assert_eq!(joining["message"], ADVICE);
        } else {
            assert_no_pair_refusal(joining);
        }
        assert_eq!(output.stdout, recorded, "{report}");
    }
    rig.finish(3);
}

#[test]
fn joining_pair_refusal_explains_the_next_step_in_text() {
    let rig = Rig::new(
        true,
        vec![
            (
                account_step(true, "active"),
                Some(refusal("account_key_unproven")),
            ),
            (
                account_step(true, "active"),
                Some(json!({"step": "status", "exit": 1})),
            ),
        ],
    );
    let output = rig.run(&["status"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("{ADVICE}\n")
    );
    let output = rig.run(&["status"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "This computer was added to your account. It finishes by itself in a few minutes, or at once with `ck account login --pair`.\n");
    rig.finish(2);
}

#[test]
fn joining_pair_refusal_is_absent_when_the_helper_does_not_answer() {
    let rig = Rig::new(
        true,
        vec![
            (
                account_step(true, "active"),
                Some(json!({"step": "status", "no_reply": true})),
            ),
            (
                account_step(true, "active"),
                Some(json!({"step": "status", "exit": 4, "reply": {
                    "error": {"code": "not_running", "message": UNCHECKED}
                }})),
            ),
            (
                account_step(true, "active"),
                Some(json!({"step": "status", "exit": 3, "raw_reply": "broken JSON"})),
            ),
            (
                account_step(true, "active"),
                Some(json!({"step": "status", "exit": 1})),
            ),
        ],
    );
    for _ in 0..4 {
        let report = output_json(&rig.run(STATUS), 0);
        assert_eq!(report["joining"]["state"], "approved");
        assert_no_pair_refusal(&report["joining"]);
    }
    assert!(!rig.helper.with_file_name("waited-without-a-limit").exists());
    rig.finish(4);
}

#[test]
fn joining_pair_refusal_is_not_probed_by_devices_list_or_without_a_pair() {
    let rig = Rig::new(true, vec![(account_step(true, "active"), None)]);
    let list = output_json(&rig.run(&["devices", "list", "--json"]), 0);
    assert_eq!(list["error"]["code"], "waiting_for_approval");
    rig.finish(0);

    let rig = Rig::new(
        false,
        vec![
            (account_step(false, "active"), None),
            (account_step(false, "pending"), None),
        ],
    );
    for state in ["approved", "waiting"] {
        let report = output_json(&rig.run(STATUS), 0);
        assert_eq!(report["joining"]["state"], state);
        assert_no_pair_refusal(&report["joining"]);
    }
    rig.finish(0);
}

#[test]
fn joining_pair_refusal_is_not_probed_after_the_account_request_ends() {
    let rig = Rig::new(
        true,
        vec![
            (account_step(true, "cancelled"), None),
            (
                account_step(true, "active").refusal(409, "enrollment_cancelled"),
                None,
            ),
            (
                account_step(true, "active").refusal(404, "enrollment_not_found"),
                None,
            ),
            (
                account_step(true, "active").refusal(403, "account_deleted"),
                None,
            ),
        ],
    );
    for _ in 0..3 {
        let report = output_json(&rig.run(STATUS), 0);
        assert_eq!(report["joining"]["state"], "cancelled");
        assert_no_pair_refusal(&report["joining"]);
    }
    let report = output_json(&rig.run(STATUS), 5);
    assert_eq!(report["error"]["code"], "account_deleted");
    assert!(report.get("joining").is_none());
    rig.finish(0);
}

#[test]
fn joining_pair_refusal_uses_only_declared_codes_for_this_request() {
    let mut elsewhere = refusal("account_key_unproven");
    elsewhere["reply"]["error"]["detail"]["enrollment_id"] = json!(OTHER_KEY_ID);
    let rig = Rig::new(
        true,
        vec![
            (account_step(true, "active"), Some(elsewhere)),
            (
                account_step(true, "active"),
                Some(refusal("new_helper_reason")),
            ),
            (
                account_step(true, "active"),
                Some(refusal("join_cancelled")),
            ),
            (
                account_step(true, "active"),
                Some(refusal("account_key_mismatch")),
            ),
        ],
    );
    let report = output_json(&rig.run(STATUS), 0);
    assert_no_pair_refusal(&report["joining"]);

    let output = rig.run(STATUS);
    let report = output_json(&output, 0);
    assert_cause(
        &report["joining"],
        "connected_devices_refused",
        "connection",
    );
    assert_eq!(
        report["joining"]["message"],
        "Connected Devices refused to add this computer. Run `ck account login --pair` to see why."
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("new_helper_reason"));

    let report = output_json(&rig.run(STATUS), 0);
    assert_cause(
        &report["joining"],
        "connected_devices_refused",
        "connection",
    );
    assert!(report["joining"]["message"]
        .as_str()
        .unwrap()
        .contains("says that this join is over"));
    assert_eq!(report["joining"]["state"], "approved");

    let report = output_json(&rig.run(STATUS), 0);
    assert_cause(&report["joining"], "account_key_mismatch", "sign_in");
    assert!(report["joining"]["message"]
        .as_str()
        .unwrap()
        .contains("Don't sign in on this computer"));
    rig.finish(4);
}
