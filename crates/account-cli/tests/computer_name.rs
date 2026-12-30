//! A name given with `ck account rename` on this computer is the name a new sign-in
//! sends, whatever way it signs in, and falls back to the system's name when the
//! saved file is missing, unreadable or not a usable name.

#![cfg(feature = "test-seam")]

#[path = "support/causes.rs"]
mod causes;
mod support;

use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_account_cli::{machine, secret_file::write_secret_atomic};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use support::{
    platform,
    standin::{StandIn, Step},
    test_platform,
};

const ACCOUNT: &str = "01K00000000000000000000080";
const OTHER_ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const SYSTEM_NAME: &str = "System Laptop";
const MACHINE_KEY_ID: &str = "signing:ck-account-machine:1";
const SEED: [u8; 32] = [7; 32];
const MARKER: &str = "SECRET_MARKER_IN_FILE";
const SAVED_NAME: &str = "Büro Studio";

#[derive(Clone, Copy, Debug)]
enum Way {
    Plain,
    Pair,
    SignedIn,
}

impl Way {
    const ALL: [Self; 3] = [Self::Plain, Self::Pair, Self::SignedIn];

    fn route(self) -> &'static str {
        match self {
            Self::Plain | Self::Pair => "/v1/machine/enroll/start",
            Self::SignedIn => "/v1/machine/enroll/first",
        }
    }
}

struct Rig {
    dir: tempfile::TempDir,
    vault: PathBuf,
}

impl Rig {
    fn new() -> Self {
        let dir = platform::tempdir();
        let vault = platform::native_vault(
            dir.path(),
            json!({"mode": "pair-login", "seed": machine::hex(&SEED)}),
        );
        fs::write(
            dir.path().join("key-present"),
            json!([MACHINE_KEY_ID]).to_string(),
        )
        .unwrap();
        Self { dir, vault }
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("cortexkit/account")
    }

    fn name_path(&self) -> PathBuf {
        self.state_dir().join("computer-name.json")
    }

    fn write_raw_name(&self, bytes: &[u8]) {
        write_secret_atomic(&self.name_path(), bytes).unwrap();
    }

    fn write_json_name(&self, name: &str) {
        self.write_raw_name(&serde_json::to_vec(&json!({"name": name})).unwrap());
    }

    fn material_script(&self, rendezvous_url: &str) -> Value {
        let x25519 = machine::hex(SigningKey::from_bytes(&[9; 32]).verifying_key().as_bytes());
        let ed25519 = machine::hex(SigningKey::from_bytes(&[8; 32]).verifying_key().as_bytes());
        json!({
            "step": "material",
            "input": {"machine_key_id": MACHINE_KEY_ID},
            "reply": {
                "x25519_pubkey_hex": x25519,
                "ed25519_pubkey_hex": ed25519,
                "platform": test_platform(),
                "capabilities": ["device-approval-v1"],
                "rendezvous_url": rendezvous_url,
            },
            "exit": 0,
        })
    }

    /// Signs in with `way` against a service that refuses the first request carrying the
    /// name, after checking which name was sent. Returns (stdout, stderr) so tests can
    /// also check that file contents never leak into messages.
    fn assert_sign_in_label(
        &self,
        way: Way,
        system_name: &str,
        account: &str,
        expected_label: &str,
    ) -> (String, String) {
        let server = StandIn::new(vec![
            Step::new("POST", way.route(), Value::Null).refusal(400, "invalid_request")
        ]);
        if !matches!(way, Way::Plain) {
            let script = json!([
                self.material_script(&server.base),
                {"step": "cancel", "input": null, "reply": {}, "exit": 0}
            ]);
            fs::write(
                self.dir.path().join("callosum-steps.json"),
                script.to_string(),
            )
            .unwrap();
        }

        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command
            .arg("--base-url")
            .arg(&server.base)
            .env(platform::STATE_ENV, self.dir.path())
            .env("CK_AUTH_BIN", &self.vault)
            .env("CK_BIN", &self.vault)
            .env("CK_ACCOUNT_TEST_SYSTEM_NAME", system_name)
            .env_remove("CK_ACCOUNT_TEST_ASSUME_TTY")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let input = match way {
            Way::Plain => {
                command.args([
                    "login",
                    "--method",
                    "github",
                    "--paste",
                    "--no-browser",
                    "--account",
                    account,
                ]);
                "1234-5678-90ab\n".to_owned()
            }
            Way::Pair => {
                command.args([
                    "login",
                    "--pair",
                    "--method",
                    "github",
                    "--paste",
                    "--no-browser",
                    "--account",
                    account,
                ]);
                String::new()
            }
            Way::SignedIn => {
                command.args(["login", "--pair", "--json", "--signed-in"]);
                app_line(account)
            }
        };

        let mut child = command.spawn().unwrap();
        // The command may end before it reads anything, because the stand-in refuses the start.
        match child.stdin.take().unwrap().write_all(input.as_bytes()) {
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
            written => written.unwrap(),
        }
        // Dropping stdin closes it, so the vault helper never waits for more input.
        let output = child.wait_with_output().unwrap();

        let requests = server.requests();
        server.finish();

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(
            output.status.code(),
            Some(1),
            "{way:?}: expected the stand-in refusal exit code\n{stdout}\n{stderr}"
        );
        assert_eq!(
            requests.len(),
            1,
            "{way:?}: expected one request carrying the name; stdout={stdout} stderr={stderr}"
        );
        assert_eq!(requests[0].method, "POST", "{way:?}");
        assert_eq!(requests[0].path, way.route(), "{way:?}");
        assert_eq!(
            requests[0].body()["label"],
            json!(expected_label),
            "{way:?}: wrong label sent"
        );
        if !matches!(way, Way::Plain) {
            assert_eq!(
                fs::read_to_string(self.dir.path().join("callosum-steps.json")).unwrap(),
                "[]",
                "{way:?}: Connected Devices script was not finished"
            );
        }
        (stdout, stderr)
    }
}

fn app_token(account: &str) -> String {
    let claims = json!({"account_id": account, "iss": "https://account.cortexkit.io",
        "aud": "cortexkit", "sub": account, "iat": 1_800_000_000, "exp": 1_800_000_900,
        "jti": "00000000-0000-4000-8000-000000000000"});
    format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims.to_string()))
}

fn app_line(account: &str) -> String {
    let token = app_token(account);
    let line = json!({"account": account, "account_jwt": token, "signin_context": "e30.c2ln"});
    format!("{line}\n")
}

#[test]
fn a_saved_name_is_used_on_all_three_ways_and_for_any_account() {
    for (account, system_name) in [
        (ACCOUNT, SYSTEM_NAME),
        // A different account than any earlier sign-in: the name is the computer's own.
        (OTHER_ACCOUNT, SYSTEM_NAME),
        // Even when the system name would be refused or is missing, the saved name works.
        (ACCOUNT, "system|name-that-account-refuses"),
        (ACCOUNT, ""),
    ] {
        for way in Way::ALL {
            let rig = Rig::new();
            rig.write_json_name(SAVED_NAME);
            rig.assert_sign_in_label(way, system_name, account, SAVED_NAME);
        }
    }
}

#[test]
fn without_a_saved_name_all_three_ways_use_the_system_name() {
    for way in Way::ALL {
        let rig = Rig::new();
        rig.assert_sign_in_label(way, SYSTEM_NAME, ACCOUNT, SYSTEM_NAME);
    }
}

#[test]
fn malformed_or_overlong_saved_names_count_as_none_on_all_three_ways() {
    let mut oversized = serde_json::to_vec(&json!({"name": MARKER})).unwrap();
    oversized.resize(64 * 1024 + 1, b' ');

    let long_name = format!("{}-{}", "x".repeat(64), MARKER);
    let cases: Vec<Vec<u8>> = vec![
        format!("not json {MARKER}").into_bytes(),
        format!("{{\"name\":\"{MARKER}\"").into_bytes(),
        format!("{{\"label\":\"{MARKER}\"}}").into_bytes(),
        format!("{{\"name\":\"{SAVED_NAME}\",\"other\":\"{MARKER}\"}}").into_bytes(),
        br#"{"name":null}"#.to_vec(),
        br#"{"name":7}"#.to_vec(),
        format!("[\"{MARKER}\"]").into_bytes(),
        br#"{"name":""}"#.to_vec(),
        format!("{{\"name\":\"bad|{MARKER}\"}}").into_bytes(),
        format!("{{\"name\":\"bad\\n{MARKER}\"}}").into_bytes(),
        serde_json::to_vec(&json!({"name": format!("é{MARKER}é") + &"é".repeat(33)})).unwrap(),
        serde_json::to_vec(&json!({"name": long_name})).unwrap(),
        oversized,
        format!("{{\"name\":\"\u{fffd}\"}} {MARKER} \u{0}").into_bytes(),
    ];

    for bytes in cases {
        for way in Way::ALL {
            let rig = Rig::new();
            rig.write_raw_name(&bytes);
            // Must fall back to the system name, never use the bad name and never stop sign-in.
            let (stdout, stderr) = rig.assert_sign_in_label(way, SYSTEM_NAME, ACCOUNT, SYSTEM_NAME);
            assert!(
                !stdout.contains(MARKER) && !stderr.contains(MARKER),
                "{way:?}: leaked file content: {stdout} {stderr}"
            );
        }
    }

    // Invalid UTF-8 bytes inside the JSON string are refused too.
    let mut raw_invalid = b"{\"name\":\"Studio ".to_vec();
    raw_invalid.extend_from_slice(&[0xff, 0xfe]);
    raw_invalid.extend_from_slice(format!(" {MARKER}\"}}").as_bytes());
    for way in Way::ALL {
        let rig = Rig::new();
        rig.write_raw_name(&raw_invalid);
        let (stdout, stderr) = rig.assert_sign_in_label(way, SYSTEM_NAME, ACCOUNT, SYSTEM_NAME);
        assert!(!stdout.contains(MARKER) && !stderr.contains(MARKER));
    }
}

#[test]
fn a_directory_in_place_of_the_saved_name_counts_as_none() {
    for way in Way::ALL {
        let rig = Rig::new();
        fs::create_dir_all(rig.name_path()).unwrap();
        fs::write(rig.name_path().join(MARKER), MARKER).unwrap();
        let (stdout, stderr) = rig.assert_sign_in_label(way, SYSTEM_NAME, ACCOUNT, SYSTEM_NAME);
        assert!(
            !stdout.contains(MARKER) && !stderr.contains(MARKER),
            "{way:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn files_others_can_read_or_unsafe_entries_count_as_none() {
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{symlink, PermissionsExt},
    };

    // Group- or world-readable files are not used, even with a valid saved name inside.
    for mode in [0o644, 0o640, 0o604] {
        for way in Way::ALL {
            let rig = Rig::new();
            rig.write_json_name(&format!("{SAVED_NAME} {MARKER}"));
            fs::set_permissions(rig.name_path(), fs::Permissions::from_mode(mode)).unwrap();
            let (stdout, stderr) = rig.assert_sign_in_label(way, SYSTEM_NAME, ACCOUNT, SYSTEM_NAME);
            assert!(!stdout.contains(MARKER) && !stderr.contains(MARKER));
        }
    }

    for way in Way::ALL {
        // A symlink at computer-name.json is not followed.
        let rig = Rig::new();
        let target = rig.state_dir().join("elsewhere.json");
        write_secret_atomic(&target, br#"{"name":"Symlink Name"}"#).unwrap();
        symlink(&target, rig.name_path()).unwrap();
        rig.assert_sign_in_label(way, SYSTEM_NAME, ACCOUNT, SYSTEM_NAME);

        // A FIFO is never waited on and counts as none.
        let rig = Rig::new();
        fs::create_dir_all(rig.state_dir()).unwrap();
        let c_path = std::ffi::CString::new(rig.name_path().as_os_str().as_bytes()).unwrap();
        // SAFETY: valid C string path in a private test directory.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        rig.assert_sign_in_label(way, SYSTEM_NAME, ACCOUNT, SYSTEM_NAME);
    }
}

#[cfg(windows)]
#[test]
fn a_saved_file_with_a_broad_dacl_counts_as_none() {
    for way in Way::ALL {
        let rig = Rig::new();
        rig.write_json_name(SAVED_NAME);
        subc_os::windows_acl::test_support::apply_sddl(&rig.name_path(), "D:P(A;;FA;;;WD)", false)
            .unwrap();
        rig.assert_sign_in_label(way, SYSTEM_NAME, ACCOUNT, SYSTEM_NAME);
    }
}

#[test]
fn resuming_a_saved_request_keeps_the_name_the_request_was_made_with() {
    let arg_sets: [&[&str]; 3] = [
        &["login", "--method", "github", "--paste", "--no-browser"],
        &["login", "--pair", "--json"],
        &["login", "--pair", "--json", "--resume"],
    ];
    // Without a name given here, today's system name may even be one that the account
    // refuses, or be missing. The saved request doesn't use it.
    let too_long = "x".repeat(65);
    let names = [
        (Some("Different Saved Name"), SYSTEM_NAME),
        (None, too_long.as_str()),
        (None, "Studio|Mac"),
        (None, ""),
    ];
    for (args, (saved_name, system_name)) in arg_sets
        .into_iter()
        .flat_map(|args| names.map(|name| (args, name)))
    {
        let rig = Rig::new();
        fs::create_dir_all(rig.state_dir()).unwrap();
        let original = "Original Request Name";
        let public = machine::hex(SigningKey::from_bytes(&SEED).verifying_key().as_bytes());
        machine::Machine {
            account: ACCOUNT.into(),
            key_id: None,
            public_key_hex: public,
            label: original.into(),
            vault_key_id: Some(MACHINE_KEY_ID.into()),
            enrollment_jti: Some("01ARZ3NDEKTSV4RRFFQ69G5FA1".into()),
            signin_method: Some("github".into()),
        }
        .save(&rig.state_dir().join("machine.json"))
        .unwrap();
        if let Some(name) = saved_name {
            rig.write_json_name(name);
        }

        let server = StandIn::new(vec![Step::new(
            "POST",
            "/v1/machine/keys/recover/challenge",
            Value::Null,
        )
        .refusal(400, "invalid_request")]);

        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command
            .arg("--base-url")
            .arg(&server.base)
            .env(platform::STATE_ENV, rig.dir.path())
            .env("CK_AUTH_BIN", &rig.vault)
            .env("CK_BIN", &rig.vault)
            .env("CK_ACCOUNT_TEST_SYSTEM_NAME", system_name)
            .env_remove("CK_ACCOUNT_TEST_ASSUME_TTY")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .args(args);
        let output = command.output().unwrap();
        let requests = server.requests();
        server.finish();

        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(requests.len(), 1, "{args:?}");
        assert_eq!(
            requests[0].path, "/v1/machine/keys/recover/challenge",
            "{args:?}"
        );
        assert_eq!(
            requests[0].body()["label_hash"],
            json!(machine::label_hash(original).unwrap()),
            "{args:?}: resumed request changed its name"
        );
        assert_ne!(
            requests[0].body()["label_hash"],
            json!(machine::label_hash("Different Saved Name").unwrap())
        );
    }
}

#[test]
fn a_new_sign_in_without_a_usable_name_refuses_before_it_asks_anything() {
    let too_long = "x".repeat(65);
    for (system_name, code) in [
        (too_long.as_str(), "invalid_machine_name"),
        ("", "missing_machine_name"),
    ] {
        let rig = Rig::new();
        fs::write(rig.dir.path().join("callosum-steps.json"), "[]").unwrap();
        let server = StandIn::new(vec![]);
        let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
            .args(["--base-url", &server.base, "login", "--pair", "--json"])
            .env(platform::STATE_ENV, rig.dir.path())
            .env("CK_AUTH_BIN", &rig.vault)
            .env("CK_BIN", &rig.vault)
            .env("CK_ACCOUNT_TEST_SYSTEM_NAME", system_name)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let line: Value = serde_json::from_slice(&output.stdout).unwrap();
        let message = match code {
            "invalid_machine_name" => "This computer's name can't be used for your account: it must be 1 to 64 bytes, without control characters or '|'. Rename the computer in the system settings, then run ck account login again.",
            "missing_machine_name" => "This computer reports no name. Set its name in the system settings, then run ck account login again.",
            _ => unreachable!(),
        };
        causes::assert_declared(&line);
        assert_eq!(
            line,
            causes::with_cause(
                json!({"event": "refused", "code": code, "message": message}),
                code,
                "input",
                "no"
            )
        );
        assert_eq!(output.status.code(), Some(1));
        assert!(!rig.dir.path().join("callosum-called").exists());
        assert!(server.requests().is_empty());
        server.finish();
    }
}
