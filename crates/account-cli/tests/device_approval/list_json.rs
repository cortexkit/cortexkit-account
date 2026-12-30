use super::*;
use cortexkit_account_cli::enrollment_state;
use std::process::{Command, Output};

const THIS_KEY: &str = "01K00000000000000000000F02";
const LIST: &[&str] = &["devices", "list", "--json"];

fn command(home: &std::path::Path, base: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
    command
        .args(["--base-url", base])
        .env(platform::STATE_ENV, home)
        .env("CK_AUTH_BIN", fake_vault(home))
        .env("CK_BIN", home.join("absent-ck"));
    command
}

fn save_machine(home: &std::path::Path, key_id: Option<&str>) -> PathBuf {
    let path = home.join("cortexkit/account/machine.json");
    let mut machine = machine_state();
    machine.key_id = key_id.map(str::to_owned);
    machine.save(&path).unwrap();
    path
}

fn one_document(output: &Output, code: i32) -> Value {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let line = output.stdout.strip_suffix(b"\n").expect("no final newline");
    assert!(!line.contains(&b'\n'), "extra stdout lines: {output:?}");
    serde_json::from_slice(line).unwrap()
}

fn recorded() -> Value {
    serde_json::from_str(include_str!(
        "../fixtures/machine-linked-keys-v1/replies.json"
    ))
    .unwrap()
}

fn linked_reply(reply: Value) -> Step {
    Step::new("GET", LINKED_KEYS_ROUTE, reply).expect(|request| {
        assert_eq!(request.bearer(), Some(WORKER_JWT));
        assert!(request.raw_body.is_empty());
    })
}

#[test]
fn recorded_list_has_connected_name_only_with_a_link_and_one_stdout_document() {
    let home = temp_state_home();
    let path = save_machine(home.path(), Some(THIS_KEY));
    let before = fs::read(&path).unwrap();
    let vector = recorded();
    assert_eq!(
        vector["request"],
        json!({"method":"GET", "path":LINKED_KEYS_ROUTE})
    );
    let mut steps = token_steps_for(THIS_KEY);
    steps.push(
        linked_reply(Value::Null)
            .status(
                vector["reply"]["status"]
                    .as_u64()
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
            .raw_reply(vector["reply"]["body"].as_str().unwrap()),
    );
    let server = StandIn::new(steps);
    let helper = callosum_list_helper(
        home.path(),
        json!({"reply":{"devices":[
            {"public_key":"01".repeat(32),"name":"Be\u{1b}ech"},
            {"public_key":"08f225fe08e94a5b1da2da4079fcd1a7647d375cc95624a6c6d65a6fc84b3243","name":"Server"},
            {"public_key":"3d3ee11c2fbf7f6a6b1e6aa16c382631ec5f1fbfc50ca3ba5a89d366d22eeaef","name":"Laptop"},
        ]}}),
    );
    let output = command(home.path(), &server.base)
        .env("CK_BIN", helper)
        .args(LIST)
        .output()
        .unwrap();
    assert_eq!(
        server.requests().len(),
        3,
        "only the token exchange and list are allowed: {output:?}"
    );
    server.finish();
    one_document(&output, 0);
    assert_eq!(
        output.stdout,
        include_bytes!("../fixtures/devices-list-json-v1/computers.json")
    );
    assert_eq!(fs::read(path).unwrap(), before);
}

#[test]
fn list_excludes_removed_keys_cleans_names_and_ignores_invalid_links() {
    let home = temp_state_home();
    save_machine(home.path(), Some(KEY_ID));
    let mut own = live_key(KEY_ID, "Stud\u{1b}y\n\u{202e}", Some(NOW));
    own["linked"] = json!({"roster":"other", "device_id":"01".repeat(32)});
    let mut short = live_key(OTHER_KEY_ID, "Server", None);
    short["linked"] = json!({"roster":"rendezvous", "device_id":"ab".repeat(31)});
    let mut uppercase = live_key("01K00000000000000000000F03", "Laptop", None);
    uppercase["linked"] = json!({"roster":"rendezvous", "device_id":"AB".repeat(32)});
    let mut removed = live_key("01K00000000000000000000F04", "Removed", None);
    removed["revoked_at_ms"] = json!(NOW);
    let mut steps = token_steps();
    steps.push(linked_reply(
        json!({"keys":[own, removed, short, uppercase]}),
    ));
    let server = StandIn::new(steps);
    let output = command(home.path(), &server.base)
        .args(LIST)
        .output()
        .unwrap();
    server.finish();
    let report = one_document(&output, 0);
    let computers = report["computers"].as_array().unwrap();
    assert_eq!(computers.len(), 3);
    assert_eq!(computers[0]["name"], "Study");
    assert_eq!(computers[0]["last_used_at_ms"], NOW);
    assert_eq!(computers[1]["name"], "Server");
    assert_eq!(computers[2]["name"], "Laptop");
    for row in computers {
        assert!(row.get("connected").is_none());
        assert!(row.get("pairing_fingerprint").is_none());
        assert!(row.get("connected_name").is_none());
    }
}

#[test]
fn older_service_gets_one_unqualified_retry_and_no_link_claims() {
    let home = temp_state_home();
    save_machine(home.path(), Some(KEY_ID));
    let mut row = live_key(KEY_ID, "Old service", None);
    row["linked"] = Value::Null;
    for (first, retry_refuses) in [(400, false), (404, false), (404, true)] {
        let mut steps = token_steps();
        steps.push(linked_reply(Value::Null).refusal(first, "invalid_request"));
        let legacy = keys_step(json!([row]));
        steps.push(if retry_refuses {
            legacy.refusal(404, "not_found")
        } else {
            legacy
        });
        let server = StandIn::new(steps);
        let output = command(home.path(), &server.base)
            .args(LIST)
            .output()
            .unwrap();
        let requests = server.requests();
        assert_eq!(
            requests.len(),
            4,
            "one linked request and one retry after exchanging the token"
        );
        assert_eq!(requests[2].query.as_deref(), Some("linked=1"));
        assert_eq!(requests[3].query, None);
        server.finish();
        let report = one_document(&output, i32::from(retry_refuses));
        if retry_refuses {
            assert_eq!(report["error"]["code"], "not_found");
            assert!(report["computers"].is_null());
        } else {
            let rows = report["computers"].as_array().unwrap();
            assert_eq!(rows.len(), 1);
            assert!(rows[0].get("connected").is_none());
            assert!(rows[0].get("pairing_fingerprint").is_none());
            assert!(rows[0].get("connected_name").is_none());
        }
    }
}

/// The query of each request for the account's computers.
fn asked_for_links(server: &StandIn) -> Vec<Option<String>> {
    let requests = server.requests();
    let lists = requests
        .iter()
        .filter(|request| request.path == "/v1/machine/keys");
    lists.map(|request| request.query.clone()).collect()
}

#[test]
fn status_text_asks_for_the_link_and_shows_the_name_without_changing_json() {
    let home = temp_state_home();
    save_machine(home.path(), Some(KEY_ID));
    let id = "01".repeat(32);
    let helper = callosum_list_helper(
        home.path(),
        json!({"reply":{"devices":[
            {"public_key":id,"name":"Beech"},
        ]}}),
    );
    let steps = || {
        let mut steps = token_steps();
        steps.extend([
            account_methods_step(json!([])),
            keys_step(json!([linked_key(
                live_key(KEY_ID, "host-name", None),
                &id
            )])),
            Step::new("GET", "/v1/machine/deletion", json!({"deletion":null})),
        ]);
        steps
    };
    let server = StandIn::new(steps());
    let text = command(home.path(), &server.base)
        .env("CK_BIN", &helper)
        .arg("status")
        .output()
        .unwrap();
    assert_eq!(asked_for_links(&server), [Some("linked=1".into())]);
    server.finish();
    assert!(text.status.success(), "{text:?}");
    assert!(String::from_utf8_lossy(&text.stdout).contains("This computer: \"Beech (host-name)\""));

    let server = StandIn::new(steps());
    let json = command(home.path(), &server.base)
        .env("CK_BIN", &helper)
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert_eq!(asked_for_links(&server), [None]);
    server.finish();
    let report = one_document(&json, 0);
    assert_eq!(report["computer"]["label"], "host-name");
    assert!(report["computer"].get("shown_name").is_none(), "{report}");
    assert_eq!(
        fs::read_to_string(helper.with_file_name("callosum-called"))
            .unwrap()
            .lines()
            .count(),
        1
    );
}

#[test]
fn approved_but_uncollected_request_only_reads_status_and_keeps_saved_files() {
    let home = temp_state_home();
    let machine_path = save_machine(home.path(), None);
    let enrollment_path = home.path().join("cortexkit/account/enrollment.json");
    let token = "test-enrollment-token";
    let approved = || {
        Step::new(
            "GET",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
            json!({"enrollment": machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, "active"), "retry_after_s":60}),
        )
        .expect(move |request| assert_eq!(request.bearer(), Some(token)))
    };
    let server = StandIn::new(vec![approved(), approved()]);
    let mut pending = pending_state(token, None);
    pending.service_origin = Some(server.base.clone());
    enrollment_state::save(&enrollment_path, &pending).unwrap();
    let machine_before = fs::read(&machine_path).unwrap();
    let enrollment_before = fs::read(&enrollment_path).unwrap();

    let run = |args: &[&str]| {
        command(home.path(), &server.base)
            .args(args)
            .output()
            .unwrap()
    };
    let list = one_document(&run(LIST), 0);
    let status = one_document(&run(&["status", "--json"]), 0);
    assert_eq!(
        server.requests().len(),
        2,
        "no collect or refresh request is allowed"
    );
    server.finish();
    assert_eq!(status["joining"]["state"], "approved");
    assert_eq!(
        list,
        json!({
            "v":1, "account":ACCOUNT, "computers":null,
            "error":{
                "code":"waiting_for_approval",
                "message":"This computer was added to your account. It finishes by itself in a few minutes, or at once with `ck account login`."
            }
        })
    );
    assert_eq!(fs::read(machine_path).unwrap(), machine_before);
    assert_eq!(fs::read(enrollment_path).unwrap(), enrollment_before);
}

#[test]
fn cancelled_request_is_reported_without_writing_a_cooldown() {
    let home = temp_state_home();
    let machine_path = save_machine(home.path(), None);
    let enrollment_path = machine_path.with_file_name("enrollment.json");
    let server = StandIn::new(vec![Step::new(
        "GET",
        format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
        json!({"enrollment": machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, "cancelled"), "retry_after_s":60}),
    )]);
    let mut pending = pending_state("test-enrollment-token", None);
    pending.service_origin = Some(server.base.clone());
    enrollment_state::save(&enrollment_path, &pending).unwrap();
    let output = command(home.path(), &server.base)
        .args(LIST)
        .output()
        .unwrap();
    server.finish();
    let reply = one_document(&output, 0);
    assert_eq!(reply["error"]["code"], "waiting_for_approval");
    assert_eq!(
        reply["error"]["message"],
        machine::Error::EnrollmentCancelled.to_string()
    );
    assert!(enrollment_path.exists());
    assert!(!machine_path
        .with_file_name("enrollment-cooldown.json")
        .exists());
}

#[test]
fn list_failure_fixtures_are_single_documents_with_status_exit_codes() {
    let home = temp_state_home();
    let server = StandIn::new(Vec::new());
    let output = command(home.path(), &server.base)
        .args(LIST)
        .output()
        .unwrap();
    server.finish();
    one_document(&output, 0);
    assert_eq!(
        output.stdout,
        include_bytes!("../fixtures/devices-list-json-v1/not-signed-in.json")
    );

    save_machine(home.path(), Some(KEY_ID));
    let server = StandIn::new(vec![token_steps().remove(0).disconnect()]);
    let output = command(home.path(), &server.base)
        .args(LIST)
        .output()
        .unwrap();
    server.finish();
    one_document(&output, 1);
    assert_eq!(
        output.stdout,
        include_bytes!("../fixtures/devices-list-json-v1/unreachable.json")
    );
}

#[cfg(unix)]
#[test]
fn locked_vault_list_fixture_matches_status_without_talking_to_service() {
    let home = temp_state_home();
    save_machine(home.path(), Some(KEY_ID));
    let server = StandIn::new(Vec::new());
    let mut command = command(home.path(), &server.base);
    let locked_vault = home.path().join("locked-vault");
    fs::write(
        &locked_vault,
        r#"#!/usr/bin/env python3
import sys
assert sys.argv[1] == 'sign'
sys.stdin.buffer.read()
print("error: Locked. Enter the vault's password with `ck auth unlock`.", file=sys.stderr)
sys.exit(4)
"#,
    )
    .unwrap();
    fs::set_permissions(&locked_vault, fs::Permissions::from_mode(0o700)).unwrap();
    let output = command
        .env("CK_AUTH_BIN", locked_vault)
        .args(LIST)
        .output()
        .unwrap();
    server.finish();
    one_document(&output, 1);
    assert_eq!(
        output.stdout,
        include_bytes!("../fixtures/devices-list-json-v1/vault-locked.json")
    );
}

#[test]
fn list_json_and_all_are_a_usage_error() {
    let home = temp_state_home();
    let server = StandIn::new(Vec::new());
    let output = command(home.path(), &server.base)
        .args(LIST)
        .arg("--all")
        .output()
        .unwrap();
    server.finish();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("cannot be used with")
            && error.contains("--json")
            && error.contains("--all"),
        "{error}"
    );
}

#[test]
fn key_refusal_uses_the_status_error_and_exit_code() {
    let home = temp_state_home();
    save_machine(home.path(), Some(KEY_ID));
    let refused = || token_steps().remove(0).refusal(401, "machine_revoked");
    let server = StandIn::new(vec![refused(), refused()]);
    let list = command(home.path(), &server.base)
        .args(LIST)
        .output()
        .unwrap();
    let status = command(home.path(), &server.base)
        .args(["status", "--json"])
        .output()
        .unwrap();
    server.finish();
    let status = one_document(&status, 1);
    assert_eq!(status["error"]["code"], "machine_revoked");
    assert_eq!(
        one_document(&list, 1),
        json!({
            "v":1, "account":ACCOUNT, "computers":null, "error":status["error"]
        })
    );
}
