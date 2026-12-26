#![cfg(unix)]

mod support;

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs,
    os::unix::{ffi::OsStringExt, fs::PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use support::{
    platform,
    standin::{StandIn, Step},
};

const NAME: &str = "Studio Mac";
const LABEL_PATH: &str = "/v1/machine/keys/self/label";
const RECORDING: &[u8] =
    include_bytes!("fixtures/machine-key-self-label-v1/self-label-put-replies.json");
const SOURCE: &str = include_str!("fixtures/machine-key-self-label-v1/SOURCE");
const DEVICE_SCRIPT: &str = r#"#!/bin/sh
: >> "$RENAME_CALLS"
[ "$#" -eq 3 ] && [ "$1" = callosum ] && [ "$2" = rename ] && [ "$3" = "$RENAME_EXPECTED_NAME" ] || exit 99
if read -r unexpected; then exit 99; fi
printf '%s\n' "$3" >> "$RENAME_CALLS"
case "$RENAME_EXIT" in
    1) printf '%s\n' '{"error":{"code":"write_failed","message":"Could not save the name"}}';;
    3) printf '%s\n' '{"error":{"code":"device_removed","message":"This device was removed","detail":{"revoked":true}}}';;
    4) printf '%s\n' '{"error":{"code":"not_running","message":"Connected Devices is not running"}}';;
esac
exit "$RENAME_EXIT"
"#;

struct Fixture {
    dir: tempfile::TempDir,
    vault: PathBuf,
    ck: PathBuf,
    calls: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = platform::tempdir();
        let account = dir.path().join("cortexkit/account");
        fs::create_dir_all(&account).unwrap();
        support::machine()
            .save(&account.join("machine.json"))
            .unwrap();
        let vault = dir.path().join("ck-auth");
        executable(
            &vault,
            &format!(
                "#!/usr/bin/env python3\nimport sys\nargs = sys.argv[1:]\n{}",
                support::signing_script()
            ),
        );
        let ck = dir.path().join("ck");
        executable(&ck, DEVICE_SCRIPT);
        let calls = dir.path().join("rename-calls");
        Self {
            dir,
            vault,
            ck,
            calls,
        }
    }

    fn command(&self, server: &StandIn) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command
            .args(["--base-url", &server.base])
            .env(platform::STATE_ENV, self.dir.path())
            .env("CK_AUTH_BIN", &self.vault)
            .env("CK_BIN", &self.ck)
            .env("RENAME_CALLS", &self.calls);
        command
    }

    fn run(&self, server: &StandIn, name: impl AsRef<OsStr>, device_exit: i32) -> Output {
        self.command(server)
            .args(["rename", "--"])
            .arg(name.as_ref())
            .env("RENAME_EXPECTED_NAME", name.as_ref())
            .env("RENAME_EXIT", device_exit.to_string())
            .output()
            .unwrap()
    }
}

fn executable(path: &Path, script: &str) {
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn token_steps() -> Vec<Step> {
    vec![
        Step::new("POST", "/v1/machine/token/challenge", Value::Null)
            .expect(|request| {
                assert_eq!(
                    request.body(),
                    &json!({"key_id":support::MACHINE_ID,"aud":"cortexkit-account"})
                );
                assert!(request.bearer().is_none());
            })
            .reply_with(|request| support::account_reply(&request.path, request.body())),
        Step::new("POST", "/v1/machine/token", Value::Null)
            .expect(|request| {
                assert_eq!(request.body().as_object().unwrap().len(), 4);
                assert_eq!(request.body()["key_id"], support::MACHINE_ID);
                assert_eq!(request.body()["aud"], "cortexkit-account");
                assert!(request.bearer().is_none());
            })
            .reply_with(|request| support::account_reply(&request.path, request.body())),
    ]
}

fn steps(status: u16, reply: Value) -> Vec<Step> {
    let mut steps = token_steps();
    steps.push(
        Step::new("PUT", LABEL_PATH, reply)
            .status(status)
            .expect(|request| {
                assert_eq!(request.raw_body, r#"{"label":"Studio Mac"}"#);
                assert_eq!(request.bearer(), Some("worker.account.jwt"));
                assert!(request.header("CK-Step-Up").is_none());
            }),
    );
    steps
}

fn stdout(output: &Output, code: i32) -> &str {
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(stdout.lines().count(), 2, "{stdout}");
    stdout
}

#[derive(Deserialize)]
struct Recording {
    observations: Vec<Observation>,
}

#[derive(Deserialize)]
struct Observation {
    name: String,
    request: RecordedRequest,
    reply: RecordedReply,
}

#[derive(Deserialize)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Deserialize)]
struct RecordedReply {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

fn observations() -> Vec<Observation> {
    let recording: Recording = serde_json::from_slice(RECORDING).unwrap();
    assert_eq!(recording.observations.len(), 17);
    recording.observations
}

#[test]
fn recorded_self_label_replies_match_source_sha256() {
    const SHA256: &str = "16d455b6fa1d4883ae59cdfe5542ae289b1e24fa1a7ab1ce9acb738b87ac5c3c";
    assert_eq!(format!("{:x}", Sha256::digest(RECORDING)), SHA256);
    assert_eq!(
        SOURCE.lines().find_map(|line| line.strip_prefix("sha256=")),
        Some(SHA256)
    );
}

const LOCAL_CASES: [&str; 5] = ["empty", "too-long", "control", "surrogate", "pipe"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelBody {
    label: String,
}

fn replay_label(case: &str, recorded_body: &str) -> String {
    // These requests cannot come from rename's one valid name argument. Send
    // a valid label so the CLI can still see and report their recorded replies.
    if LOCAL_CASES.contains(&case) || matches!(case, "malformed-json" | "duplicate-member") {
        return NAME.to_owned();
    }
    if case == "target-key-member" {
        // Rename addresses the calling machine, so keep the label but not the target.
        let body: Value = serde_json::from_str(recorded_body).unwrap();
        return body["label"].as_str().unwrap().to_owned();
    }
    serde_json::from_str::<LabelBody>(recorded_body)
        .unwrap()
        .label
}

fn recorded_refusal(case: &str) -> Option<&'static str> {
    Some(match case {
        "success:off" | "success:preparing" | "success:enforced" | "same-label:off"
        | "same-label:preparing" | "same-label:enforced" => return None,
        "empty" | "too-long" | "control" | "surrogate" | "pipe" | "malformed-json"
        | "duplicate-member" | "target-key-member" => {
            "Use a name with 1 to 64 UTF-8 bytes and no control characters or '|'. (invalid_request, HTTP 400)"
        }
        "human-account-token" => {
            "The account service couldn't authenticate this computer. Run `ck account login` first. (auth_failed, HTTP 401)"
        }
        "retired-key" => {
            "This computer is no longer enrolled. Run `ck account login` first. (machine_revoked, HTTP 401)"
        }
        "missing-key" => {
            "This computer is no longer enrolled. Run `ck account login` first. (machine_not_found, HTTP 401)"
        }
        _ => panic!("unexpected recorded observation {case}"),
    })
}

#[test]
fn rename_replays_all_recorded_self_label_replies() {
    for Observation {
        name: case,
        request,
        reply,
    } in observations()
    {
        let name = replay_label(&case, &request.body);
        let mut step = Step::new("PUT", &request.path, Value::Null)
            .status(reply.status)
            .raw_reply(reply.body);
        for (header, value) in reply.headers {
            step = step.header(header, value);
        }
        let mut steps = token_steps();
        steps.push(step);
        let server = StandIn::new(steps);
        let fixture = Fixture::new();
        let output = fixture.run(&server, &name, 0);

        let requests = server.requests();
        assert_eq!(
            requests.len(),
            3,
            "{case}: expected token exchange and one PUT"
        );
        let put = &requests[2];
        assert_eq!(put.method, request.method, "{case}");
        assert_eq!(put.path, request.path, "{case}");
        assert_eq!(
            put.header("Content-Type"),
            Some(request.headers["Content-Type"].as_str()),
            "{case}"
        );
        let sent: LabelBody = serde_json::from_str(&put.raw_body)
            .unwrap_or_else(|error| panic!("{case}: expected only a label member: {error}"));
        assert_eq!(sent.label, name, "{case}");
        assert!(put.header("CK-Step-Up").is_none(), "{case}");
        server.finish();

        let (exit, account) = match recorded_refusal(&case) {
            None => (0, format!("Account: renamed to {name}")),
            Some(reason) => (3, format!(
                "Account: couldn't rename this computer: {reason}; run `ck account rename <name>` again with the same name to finish."
            )),
        };
        assert_eq!(output.status.code(), Some(exit), "{case}: {output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("{account}\nConnected Devices: renamed\n"),
            "{case}"
        );
        assert_eq!(output.stderr, b"", "{case}");
        assert_eq!(
            fs::read_to_string(&fixture.calls).unwrap(),
            format!("{name}\n"),
            "{case}"
        );
    }
}

#[test]
fn rename_updates_both_halves_without_approval() {
    let fixture = Fixture::new();
    let server = StandIn::new(steps(200, json!({"future_field":{"anything":true}})));
    let output = fixture.run(&server, NAME, 0);
    assert_eq!(
        stdout(&output, 0),
        "Account: renamed to Studio Mac\nConnected Devices: renamed\n"
    );
    assert_eq!(fs::read_to_string(&fixture.calls).unwrap(), "Studio Mac\n");
    server.finish();
}

#[test]
fn both_halves_get_the_name_in_normalization_form_c() {
    for (typed, sent) in [
        ("Bu\u{308}ro", "B\u{fc}ro".to_owned()),
        // These Hindi and Bengali letters are always two characters in Form C.
        (
            "\u{958}\u{932}\u{92e}",
            "\u{915}\u{93c}\u{932}\u{92e}".to_owned(),
        ),
        (
            "\u{9ac}\u{9be}\u{9dc}\u{9bf}",
            "\u{9ac}\u{9be}\u{9a1}\u{9bc}\u{9bf}".to_owned(),
        ),
        // 90 bytes as typed, 60 as sent.
        (&"e\u{301}".repeat(30), "\u{e9}".repeat(30)),
    ] {
        let fixture = Fixture::new();
        let label = sent.clone();
        let mut steps = token_steps();
        steps.push(
            Step::new("PUT", LABEL_PATH, Value::Null)
                .status(204)
                .expect(move |request| assert_eq!(request.body(), &json!({"label": label}))),
        );
        let server = StandIn::new(steps);
        let output = fixture
            .command(&server)
            .args(["rename", "--", typed])
            .env("RENAME_EXPECTED_NAME", &sent)
            .env("RENAME_EXIT", "0")
            .output()
            .unwrap();
        assert_eq!(
            stdout(&output, 0),
            format!("Account: renamed to {sent}\nConnected Devices: renamed\n")
        );
        server.finish();
    }
}

#[test]
fn a_name_the_account_refuses_is_reported() {
    let fixture = Fixture::new();
    let server = StandIn::new(steps(400, json!({"error": "label_invalid"})));
    let output = fixture.run(&server, NAME, 0);
    let text = stdout(&output, 3);
    assert!(
        text.contains("The computer name was refused. (label_invalid, HTTP 400)"),
        "{text}"
    );
    server.finish();
}

#[test]
fn device_unavailable_says_to_rerun_and_the_same_name_finishes() {
    let fixture = Fixture::new();
    let mut replies = steps(200, json!({"label":NAME}));
    replies.extend(steps(204, Value::Null));
    let server = StandIn::new(replies);

    let output = fixture.run(&server, NAME, 4);
    let text = stdout(&output, 4);
    assert!(
        text.starts_with("Account: renamed to Studio Mac\n"),
        "{text}"
    );
    assert!(text.contains("Connected Devices is not running"), "{text}");
    assert!(
        text.contains("run `ck account rename <name>` again with the same name to finish"),
        "{text}"
    );

    let output = fixture.run(&server, NAME, 0);
    assert_eq!(
        stdout(&output, 0),
        "Account: renamed to Studio Mac\nConnected Devices: renamed\n"
    );
    assert_eq!(
        fs::read_to_string(&fixture.calls).unwrap(),
        "Studio Mac\nStudio Mac\n"
    );
    server.finish();
}

#[test]
fn device_refusal_exits_three_after_account_success() {
    let fixture = Fixture::new();
    let server = StandIn::new(steps(200, Value::Null));
    let output = fixture.run(&server, NAME, 3);
    assert_eq!(stdout(&output, 3), "Account: renamed to Studio Mac\nConnected Devices: rename refused: This device was removed\n");
    server.finish();
}

fn surrogate_arg() -> OsString {
    // UTF-8 cannot represent U+D800. Unix argv can carry its would-be bytes.
    OsString::from_vec(b"computer\xed\xa0\x80".to_vec())
}

fn assert_invalid_utf8_argument(output: &Output) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, b"");
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(
        stderr.starts_with("error: invalid UTF-8 was detected in one or more arguments\n"),
        "{stderr}"
    );
}

#[test]
fn recorded_invalid_labels_do_not_contact_account_or_connected_devices() {
    let observations = observations();
    for case in LOCAL_CASES {
        let observation = observations.iter().find(|item| item.name == case).unwrap();
        assert_eq!(observation.reply.status, 400, "{case}");
        assert_eq!(
            serde_json::from_str::<Value>(&observation.reply.body).unwrap(),
            json!({"error": "invalid_request"}),
            "{case}"
        );
        let server = StandIn::new(vec![]);
        let fixture = Fixture::new();
        if case == "surrogate" {
            assert_eq!(observation.request.body, r#"{"label":"computer\ud800"}"#);
            assert_invalid_utf8_argument(&fixture.run(&server, surrogate_arg(), 0));
        } else {
            let body: LabelBody = serde_json::from_str(&observation.request.body).unwrap();
            let output = fixture.run(&server, body.label, 0);
            assert_eq!(
                stdout(&output, 3),
                "Account: name refused; use 1 to 64 UTF-8 bytes without control characters or '|'.\n\
                 Connected Devices: not attempted because the name is invalid.\n",
                "{case}"
            );
            assert_eq!(output.stderr, b"", "{case}");
        }
        assert!(server.requests().is_empty(), "{case}: contacted Account");
        assert!(!fixture.calls.exists(), "{case}: called Connected Devices");
        server.finish();
    }
}

#[test]
fn login_reports_invalid_utf8_arguments_without_panicking() {
    let fixture = Fixture::new();
    let server = StandIn::new(vec![]);
    let output = fixture
        .command(&server)
        .args(["login", "--account"])
        .arg(surrogate_arg())
        .output()
        .unwrap();
    assert_invalid_utf8_argument(&output);
    assert!(server.requests().is_empty());
    assert!(!fixture.calls.exists());
    server.finish();
}

#[test]
fn account_refusal_still_attempts_connected_devices_and_wins_over_unavailable() {
    let fixture = Fixture::new();
    let server = StandIn::new(steps(403, json!({"error":"machine_revoked"})));
    let output = fixture.run(&server, NAME, 4);
    let text = stdout(&output, 3);
    let (account, devices) = text.split_once('\n').unwrap();
    assert!(
        account.contains("This computer is no longer enrolled"),
        "{text}"
    );
    assert!(account.contains("command again to finish"), "{text}");
    assert!(
        devices.contains("Connected Devices is not running"),
        "{text}"
    );
    assert_eq!(fs::read_to_string(&fixture.calls).unwrap(), "Studio Mac\n");
    server.finish();
}

#[test]
fn rename_does_not_echo_unrecognized_account_error_strings() {
    let fixture = Fixture::new();
    let server = StandIn::new(steps(
        401,
        json!({"error": "worker.account.jwt", "detail": "untrusted reply text"}),
    ));
    let output = fixture.run(&server, NAME, 0);
    assert_eq!(
        stdout(&output, 3),
        "Account: couldn't rename this computer: the account service didn't accept the update (HTTP 401); run `ck account rename <name>` again with the same name to finish.\n\
         Connected Devices: renamed\n"
    );
    assert_eq!(output.stderr, b"");
    server.finish();
}

#[test]
fn device_exit_one_is_a_failure_not_unavailable() {
    let fixture = Fixture::new();
    let server = StandIn::new(steps(200, Value::Null));
    let output = fixture.run(&server, NAME, 1);
    let text = stdout(&output, 1);
    assert!(text.contains("Could not save the name"), "{text}");
    server.finish();
}

fn computer_name_path(fixture: &Fixture) -> PathBuf {
    fixture
        .dir
        .path()
        .join("cortexkit/account/computer-name.json")
}

fn rename_steps(name: &str, status: u16, reply: Value) -> Vec<Step> {
    let mut steps = token_steps();
    let expected = name.to_owned();
    steps.push(
        Step::new("PUT", LABEL_PATH, reply)
            .status(status)
            .expect(move |request| {
                assert_eq!(request.body(), &json!({"label": expected}));
            }),
    );
    steps
}

#[test]
fn rename_saves_name_owner_only_without_changing_machine_json() {
    let fixture = Fixture::new();
    let name_path = computer_name_path(&fixture);
    cortexkit_account_cli::secret_file::write_secret_atomic(
        &name_path,
        br#"{"name":"Previous name"}"#,
    )
    .unwrap();
    fs::set_permissions(&name_path, fs::Permissions::from_mode(0o644)).unwrap();

    let machine_path = fixture.dir.path().join("cortexkit/account/machine.json");
    let machine_before = fs::read(&machine_path).unwrap();

    let server = StandIn::new(rename_steps("Büro Mac", 200, json!({})));
    let output = fixture
        .command(&server)
        .args(["rename", "--", "Bu\u{308}ro Mac"])
        .env("RENAME_EXPECTED_NAME", "Büro Mac")
        .env("RENAME_EXIT", "0")
        .output()
        .unwrap();
    server.finish();
    assert_eq!(
        stdout(&output, 0),
        "Account: renamed to B\u{fc}ro Mac\nConnected Devices: renamed\n"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&name_path).unwrap()).unwrap(),
        json!({"name": "B\u{fc}ro Mac"})
    );
    assert_eq!(
        fs::metadata(&name_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read(&machine_path).unwrap(), machine_before);

    // A later rename replaces the saved name.
    let server = StandIn::new(rename_steps("Second Name", 204, Value::Null));
    let output = fixture
        .command(&server)
        .args(["rename", "--", "Second Name"])
        .env("RENAME_EXPECTED_NAME", "Second Name")
        .env("RENAME_EXIT", "0")
        .output()
        .unwrap();
    server.finish();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&name_path).unwrap()).unwrap(),
        json!({"name": "Second Name"})
    );
}

#[test]
fn rename_saves_name_when_account_took_it_even_if_devices_failed() {
    for (device_exit, expected_exit, name) in [
        (0, 0, "Both Updated"),
        (1, 1, "Device Failed"),
        (3, 3, "Device Refused"),
        (4, 4, "Device Unavailable"),
    ] {
        let fixture = Fixture::new();
        let server = StandIn::new(rename_steps(name, 200, json!({})));
        let output = fixture
            .command(&server)
            .args(["rename", "--", name])
            .env("RENAME_EXPECTED_NAME", name)
            .env("RENAME_EXIT", device_exit.to_string())
            .output()
            .unwrap();
        server.finish();
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{name}: {output:?}"
        );
        let name_path = computer_name_path(&fixture);
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&name_path).unwrap()).unwrap(),
            json!({"name": name}),
            "account took {name} but it was not saved"
        );
        assert_eq!(
            fs::metadata(&name_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn rename_does_not_save_name_when_account_did_not_take_it() {
    for (status, reply, expected_exit, label) in [
        (
            400,
            json!({"error":"label_invalid"}),
            3,
            "Refused By Account",
        ),
        (
            403,
            json!({"error":"machine_revoked"}),
            3,
            "Revoked Computer",
        ),
        (500, json!({"error":"internal_error"}), 1, "Server Failure"),
        (
            403,
            json!({"error":"account_deleted"}),
            5,
            "Deleted Account",
        ),
    ] {
        let fixture = Fixture::new();
        let server = StandIn::new(rename_steps(label, status, reply));
        let output = fixture
            .command(&server)
            .args(["rename", "--", label])
            .env("RENAME_EXPECTED_NAME", label)
            .env("RENAME_EXIT", "0")
            .output()
            .unwrap();
        server.finish();
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{label}: {output:?}"
        );
        assert!(
            !computer_name_path(&fixture).exists(),
            "failed account rename saved {label}"
        );
    }

    // A name refused locally never reaches the service and saves nothing.
    let fixture = Fixture::new();
    let server = StandIn::new(vec![]);
    let too_long = "x".repeat(65);
    let output = fixture.run(&server, &too_long, 0);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(!computer_name_path(&fixture).exists());
    server.finish();
}

#[test]
fn rename_save_failure_keeps_result_and_warns_in_one_sentence() {
    const WARNING: &str =
        "The name could not be saved on this computer, so after a new sign-in it will use the system's name.";
    for (device_exit, expected_exit) in [(0, 0), (4, 4)] {
        let fixture = Fixture::new();
        // A directory at the target path makes the atomic replace refuse the destination.
        fs::create_dir_all(computer_name_path(&fixture)).unwrap();
        let server = StandIn::new(rename_steps(NAME, 200, json!({})));
        let output = fixture.run(&server, NAME, device_exit);
        server.finish();
        assert_eq!(output.status.code(), Some(expected_exit), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let text = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert_eq!(lines[0], "Account: renamed to Studio Mac");
        assert_eq!(
            lines.iter().filter(|line| **line == WARNING).count(),
            1,
            "{text}"
        );
        if device_exit == 0 {
            assert_eq!(lines[2], "Connected Devices: renamed");
        } else {
            assert!(
                lines[2].contains("Connected Devices is not running"),
                "{text}"
            );
        }
        assert!(computer_name_path(&fixture).is_dir());
    }
}
