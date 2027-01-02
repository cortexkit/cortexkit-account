#![cfg(feature = "test-seam")]

#[path = "publisher_key/browser.rs"]
mod browser;
#[path = "publisher_key/catalog_claim.rs"]
mod catalog_claim;
#[path = "publisher_key/json_output.rs"]
mod json_output;
mod support;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::OnceLock,
};
use support::{
    platform::{native_vault, tempdir, STATE_ENV},
    standin::{StandIn, Step},
    PUBLIC,
};

const SCOPE: &str = "studio-9";
const KEY_ID: &str = "signing:catalog-publisher:studio-9";
const ORG: &str = "01JGFJJZ00C47A106E00000003";
const SCOPE_PATH: &str = "/v1/scopes/studio-9";
const FIRST_PATH: &str = "/v1/scopes/studio-9/keys/first";
const FINGERPRINT: &str = "21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9";
const ATTESTATION: &str = "opaque.PUBLISHER_ATTESTATION_MUST_NOT_LEAK.signature";
const OBSERVATIONS: &[u8] = include_bytes!("fixtures/catalog-keys-v1/keys-first.json");

#[test]
fn catalog_observation_bytes_match_recorded_digest() {
    assert_eq!(OBSERVATIONS.len(), 15_373);
    assert_eq!(
        format!("{:x}", Sha256::digest(OBSERVATIONS)),
        "738ae7b7192dadcdc8d75a662d508c38ba4ddc470353bfe37b98c9a40896a900"
    );
}

#[test]
fn plain_publisher_first_key_stdout_is_unchanged_byte_for_byte() {
    let vault = Vault::new(false);
    let account = account(None);
    let catalog = StandIn::new(vec![
        listed(json!([])),
        first(None, success_reply("first-key-personal")).status(201),
    ]);
    let output = vault.run(&account, &catalog, &["--scope", SCOPE], None);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stderr, b"");
    assert_eq!(output.stdout, b"The Credential Vault may now ask you to confirm: in its own window on this computer's screen, or on another device of yours. On a server without a screen, it asks here for this computer's password.\n\
Entorhinal can sign with this key for publishing.\n\
Authorization page: https://github.com/login/device\n\
Device code: TEST-CODE\n\
Open this URL manually: https://github.com/login/device\n\
Catalog scope: studio-9\n\
Vault key: signing:catalog-publisher:studio-9\n\
Fingerprint: 21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9\n");
    account.finish();
    catalog.finish();
}

fn observations() -> &'static [Value] {
    static OBSERVED: OnceLock<Value> = OnceLock::new();
    OBSERVED.get_or_init(|| serde_json::from_slice(OBSERVATIONS).unwrap())["cases"]
        .as_array()
        .unwrap()
}

fn observation(name: &str) -> &'static Value {
    observations()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("missing catalog observation {name}"))
}

fn recorded_reply(step: Step, case: &str) -> Step {
    let reply = &observation(case)["reply"];
    assert_eq!(reply["content_type"], "application/json");
    step.status(reply["status"].as_u64().unwrap().try_into().unwrap())
        .raw_reply(reply["body"].as_str().unwrap())
}

struct Vault {
    root: tempfile::TempDir,
    bin: PathBuf,
    key_id: String,
}

impl Vault {
    fn new(existing: bool) -> Self {
        Self::for_scope(SCOPE, existing)
    }

    fn for_scope(scope: &str, existing: bool) -> Self {
        let root = tempdir();
        // The CLI strips one leading `@`, so the vault key always uses the bare name.
        let bare = scope.strip_prefix('@').unwrap_or(scope);
        let key_id = format!("signing:catalog-publisher:{bare}");
        let bin = native_vault(
            root.path(),
            json!({"mode": "publisher", "credential_id": key_id}),
        );
        if existing {
            fs::write(root.path().join("key-present"), json!([key_id]).to_string()).unwrap();
        }
        Self { root, bin, key_id }
    }

    fn with_grants(&self, read: bool, sign: bool) {
        for (op, present) in [("read", read), ("sign", sign)] {
            let path = self.root.path().join(format!("grant-{op}"));
            if present {
                fs::write(path, op).unwrap();
            } else {
                let _ = fs::remove_file(path);
            }
        }
    }

    fn fail_grant(&self, op: &str) {
        self.configure("fail_grant", json!(op));
    }

    fn configure(&self, member: &str, value: Value) {
        let path = self.root.path().join("native-vault.json");
        let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        config[member] = value;
        fs::write(path, config.to_string()).unwrap();
    }

    /// The vault never answers `verb`.
    fn hang(&self, verb: &str) {
        let path = self.root.path().join("native-vault.json");
        let mut config: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        config["no_reply"] = json!(verb);
        fs::write(path, config.to_string()).unwrap();
    }

    fn grant_argv(&self, operation: &str) -> Value {
        json!([
            "grant",
            "--principal",
            "reserved:entorhinal",
            "--selector-kind",
            "exact",
            "--selector",
            self.key_id,
            "--operation",
            operation
        ])
    }

    fn run(
        &self,
        account: &StandIn,
        catalog: &StandIn,
        args: &[&str],
        input: Option<&str>,
    ) -> Output {
        let mut command = self.command(account, catalog, args);
        let output = if let Some(input) = input {
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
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
        } else {
            command.output().unwrap()
        };
        self.checked_output(&output);
        output
    }

    fn command(&self, account: &StandIn, catalog: &StandIn, args: &[&str]) -> Command {
        let root = self.root.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        if args.contains(&"--json") {
            // Detect a browser launch without using --no-browser, which would mask it.
            command.env("CK_ACCOUNT_TEST_BROWSER_LOG", root.join("browser.log"));
        } else {
            command.arg("--no-browser");
        }
        command
            .current_dir(root)
            .env(STATE_ENV, root.join("state"))
            .env("CK_AUTH_BIN", &self.bin)
            .env("NO_PROXY", "127.0.0.1")
            .env("RUST_LOG", "trace")
            .args(["--base-url", &account.base, "publisher-key"])
            .args(["--catalog-base-url", &catalog.base])
            .args(args);
        let config = fs::read_to_string(root.join("native-vault.json")).unwrap();
        if config.contains("no_reply") {
            // The calls that do answer have to stay below this, also on a slow Mac that checks
            // a new program at its first start.
            command.env("CK_ACCOUNT_TEST_VAULT_TIMEOUT_MS", "10000");
        }
        command
    }

    fn checked_output(&self, output: &Output) {
        assert_not_logged(&output.stdout);
        assert_not_logged(&output.stderr);
        self.assert_no_secret_files(self.root.path());
    }

    fn assert_no_secret_files(&self, path: &Path) {
        for entry in path.read_dir().unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                self.assert_no_secret_files(&path);
            } else if path != self.bin {
                assert_not_logged(&fs::read(path).unwrap());
            }
        }
    }

    fn assert_calls(&self, minted: bool) {
        self.assert_calls_with_sign_in(minted, false);
    }

    fn assert_calls_with_sign_in(&self, minted: bool, signed_in: bool) {
        // A fresh vault has no Entorhinal grants, so the CLI lists grants once and
        // then grants `read` and `sign` with the exact vault arguments.
        let argv = fs::read_to_string(self.root.path().join("argv.jsonl")).unwrap();
        let calls: Vec<Value> = argv
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let mut expected = vec![json!(["list", "--json"])];
        if minted {
            expected.push(json!([
                "mint-signing-key",
                "--id",
                self.key_id,
                "--operator-sign"
            ]));
        }
        expected.push(json!(["sign", "--id", self.key_id, "--payload-file", "-"]));
        expected.push(json!(["grants"]));
        expected.push(self.grant_argv("read"));
        expected.push(self.grant_argv("sign"));
        if signed_in {
            expected.push(json!([
                "sign",
                "--id",
                "signing:ck-account-machine:1",
                "--payload-file",
                "-"
            ]));
        }
        assert_eq!(calls, expected);
        assert_eq!(self.root.path().join("minted").exists(), minted);
        assert!(self.root.path().join("grant-read").exists());
        assert!(self.root.path().join("grant-sign").exists());
    }

    fn assert_calls_already_granted(&self, minted: bool) {
        // Both grants are already present, so the CLI lists grants once and makes
        // no `grant` calls at all.
        let argv = fs::read_to_string(self.root.path().join("argv.jsonl")).unwrap();
        let calls: Vec<Value> = argv
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let mut expected = vec![json!(["list", "--json"])];
        if minted {
            expected.push(json!([
                "mint-signing-key",
                "--id",
                self.key_id,
                "--operator-sign"
            ]));
        }
        expected.push(json!(["sign", "--id", self.key_id, "--payload-file", "-"]));
        expected.push(json!(["grants"]));
        assert_eq!(calls, expected);
    }
}

fn assert_not_logged(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    for marker in [
        "PUBLISHER_ATTESTATION_MUST_NOT_LEAK",
        "<claim_attestation>",
        "<first_key_attestation>",
        "<recover_key_attestation>",
        "<account_jwt>",
        browser::COMPUTER_TOKEN,
        "eyJhbGciOiJFZERTQSIsImtpZCI6ImNhdGFsb2ctYWNjb3VudC10ZXN0In0.",
    ] {
        assert!(!text.contains(marker), "the CLI logged or saved a secret");
    }
}

fn binding(scope: &str, org: Option<&str>, action: &str) -> Value {
    let mut binding = json!({"action": action, "scope": scope, "public_key": PUBLIC});
    if let Some(org) = org {
        binding["org"] = json!(org);
    }
    binding
}

fn account(org: Option<&'static str>) -> StandIn {
    StandIn::new(single_key_sign_in(SCOPE, org))
}

fn single_key_sign_in(scope: &'static str, org: Option<&'static str>) -> Vec<Step> {
    key_sign_in(scope, org, "first_key")
}

fn key_sign_in(scope: &'static str, org: Option<&'static str>, action: &'static str) -> Vec<Step> {
    vec![
        Step::new(
            "POST",
            "/v1/login/start",
            json!({
                "login_handle": "step-up-handle",
                "verification_uri": "https://github.com/login/device",
                "user_code": "TEST-CODE",
                "expires_in": 60,
                "interval": 1,
            }),
        )
        .expect(move |req| {
            let expected = json!({"method": "github", "intent": "catalog_key", "catalog_binding": binding(scope, org, action)});
            assert_eq!(req.raw_body, expected.to_string());
        }),
        Step::new(
            "POST",
            "/v1/login/poll",
            json!({"status": "complete", "attestation": ATTESTATION}),
        )
        .expect(|req| assert_eq!(req.body(), &json!({"login_handle": "step-up-handle"}))),
    ]
}

fn listed(keys: Value) -> Step {
    listed_scope(SCOPE_PATH, keys)
}

fn listed_scope(path: impl Into<String>, keys: Value) -> Step {
    Step::new("GET", path, json!({"keys": keys, "future_field": true})).expect(|req| {
        assert!(req.body.is_none());
        assert!(req.header("authorization").is_none());
    })
}

fn success_reply(case: &str) -> Value {
    key_reply_for_vault(observation(case)["reply"]["body"].as_str().unwrap())
}

fn key_reply_for_vault(body: &str) -> Value {
    let mut reply: Value = serde_json::from_str(body).unwrap();
    // The catalog samples have no matching private keys available to this test. Only
    // the key and its fingerprint are replaced so the stand-in vault can sign for it.
    reply["key"]["public_key"] = json!(PUBLIC);
    reply["key"]["fingerprint"] =
        json!(cortexkit_account_cli::machine::fingerprint(PUBLIC).unwrap());
    reply
}

fn first(org: Option<&'static str>, reply: Value) -> Step {
    key_post(FIRST_PATH, org, ATTESTATION, reply)
}

fn key_post(
    path: impl Into<String>,
    org: Option<&'static str>,
    attestation: &'static str,
    reply: Value,
) -> Step {
    Step::new("POST", path, reply).expect(move |req| {
        assert!(req.header("authorization").is_none());
        assert!(req.header("ck-step-up").is_none());
        assert_eq!(req.header("content-type"), Some("application/json"));
        let org_member = org.map_or_else(String::new, |org| format!("\"org\":\"{org}\","));
        assert!(
            req.raw_body
                == format!(
                    r#"{{{org_member}"attestation":"{attestation}","public_key":"{PUBLIC}"}}"#
                ),
            "key request did not carry its exact binding and attestation"
        );
    })
}

fn success(output: Output) -> String {
    success_for(output, SCOPE, KEY_ID)
}

fn success_for(output: Output, scope: &str, key_id: &str) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains(&format!("Catalog scope: {scope}")));
    assert!(stdout.contains(&format!("Vault key: {key_id}")));
    assert!(stdout.contains(&format!("Fingerprint: {FINGERPRINT}")));
    assert!(
        stdout.contains("Entorhinal can sign with this key for publishing"),
        "missing Entorhinal grant line: {stdout}"
    );
    stdout
}

#[test]
fn publisher_key_mints_signs_in_and_registers() {
    let vault = Vault::new(false);
    let account = account(None);
    let catalog = StandIn::new(vec![
        listed(json!([])),
        first(None, success_reply("first-key-personal")).status(201),
    ]);
    let output = vault.run(&account, &catalog, &["--scope", SCOPE], None);
    assert!(success(output).contains("Device code: TEST-CODE"));
    vault.assert_calls(true);
    account.finish();
    catalog.finish();
}

#[test]
fn already_registered_key_skips_sign_in() {
    let vault = Vault::new(true);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![listed(json!([
        success_reply("first-key-personal")["key"]
    ]))]);
    let output = vault.run(&account, &catalog, &["--scope", SCOPE], None);
    assert!(
        account.requests().is_empty(),
        "an already registered key must not start sign-in"
    );
    assert!(!success(output).contains("Device code:"));
    vault.assert_calls(false);
    account.finish();
    catalog.finish();
}

#[test]
fn existing_vault_key_is_reused_and_org_is_bound_in_both_requests() {
    let vault = Vault::new(true);
    let account = account(Some(ORG));
    let catalog = StandIn::new(vec![
        listed(json!([])),
        first(Some(ORG), success_reply("first-key-org")).status(201),
    ]);
    success(vault.run(&account, &catalog, &["--scope", SCOPE, "--org", ORG], None));
    vault.assert_calls(false);
    account.finish();
    catalog.finish();
}

#[test]
fn apple_sign_in_reuses_code_verification_for_the_attestation() {
    let vault = Vault::new(true);
    let account = StandIn::new(vec![
        Step::new(
            "POST",
            "/v1/login/apple/start",
            json!({"login_handle": "step-up-handle", "authorize_url": "https://appleid.apple.com/auth/authorize?client_id=io.cortexkit.account&redirect_uri=https%3A%2F%2Faccount.cortexkit.io%2Fv1%2Flogin%2Fapple%2Fcallback&response_type=code+id_token&scope=name+email&response_mode=form_post&state=step-up-handle&nonce=fixture-nonce"}),
        )
        .expect(|req| {
            assert_eq!(req.body(), &json!({"intent": "catalog_key", "catalog_binding": binding(SCOPE, None, "first_key")}));
        }),
        Step::new(
            "POST",
            "/v1/login/verify",
            json!({"status": "complete", "attestation": ATTESTATION}),
        )
        .expect(|req| {
            assert_eq!(req.body(), &json!({"login_handle": "step-up-handle", "code": "87654321"}));
        }),
    ]);
    let catalog = StandIn::new(vec![
        listed(json!([])),
        first(None, success_reply("first-key-personal")).status(201),
    ]);
    let output = vault.run(
        &account,
        &catalog,
        &["--scope", SCOPE, "--method", "apple"],
        Some("87654321\n"),
    );
    assert!(success(output).contains("CortexKit confirmation code:"));
    account.finish();
    catalog.finish();
}

#[test]
fn invalid_scopes_do_not_touch_the_vault_or_send_requests() {
    let vault = Vault::new(false);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![]);
    let long = "a".repeat(40);
    for (scope, hint) in [
        ("", "lowercase ASCII"),
        ("Studio", "lowercase ASCII"),
        ("a/b", "lowercase ASCII"),
        ("é", "lowercase ASCII"),
        ("-start", "lowercase ASCII"),
        ("end-", "lowercase ASCII"),
        ("keysv-bad--scope", "single hyphens"),
        (&long, "lowercase ASCII"),
        ("cortexkit", "certified offline"),
    ] {
        let output = vault.run(&account, &catalog, &[&format!("--scope={scope}")], None);
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains(hint));
    }
    assert!(!vault.root.path().join("argv.jsonl").exists());
    assert!(account.requests().is_empty());
    assert!(catalog.requests().is_empty());
    account.finish();
    catalog.finish();
}

fn refusal(code: &str, field: Option<&str>) -> Value {
    json!({"error": {"code": code, "message": format!("refused {ATTESTATION}"), "detail": field.map(|field| json!({"field": field}))}})
}

fn refused(output: Output, code: &str, hint: &str) {
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains(code) && stderr.contains(hint), "{stderr}");
}

#[test]
fn unknown_catalog_route_does_not_start_a_claim() {
    let vault = Vault::new(true);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![Step::new(
        "GET",
        SCOPE_PATH,
        refusal("not_found", None),
    )
    .status(404)]);
    let output = vault.run(&account, &catalog, &["--scope", SCOPE], None);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("404"));
    account.finish();
    catalog.finish();
}

#[test]
fn recorded_registration_refusals_show_next_steps() {
    let wrong_identity = "check that --org names the organization";
    let cases = [
        (
            "scope-unknown",
            "scope_unknown",
            "Run the command again to claim it",
            None,
        ),
        (
            "attestation-invalid-wrong-account",
            "attestation_invalid",
            wrong_identity,
            None,
        ),
        (
            "attestation-invalid-extra-org",
            "attestation_invalid",
            wrong_identity,
            Some(ORG),
        ),
        (
            "attestation-invalid-missing-org",
            "attestation_invalid",
            wrong_identity,
            None,
        ),
        (
            "attestation-invalid-wrong-key",
            "attestation_invalid",
            wrong_identity,
            None,
        ),
        ("not-org-admin", "not_org_admin", "Ask an admin", Some(ORG)),
        (
            "attestation-spent",
            "attestation_spent",
            "Run the command again",
            None,
        ),
        (
            "action-not-allowed",
            "action_not_allowed",
            "Use key rotation, or recovery",
            None,
        ),
        ("key-reused", "key_reused", "Check its registration", None),
        (
            "statement-invalid",
            "statement_invalid",
            "Check the `public_key` field",
            None,
        ),
        (
            "name-invalid",
            "name_invalid",
            "Check the scope and organization arguments",
            None,
        ),
    ];
    assert_eq!(cases.len() + 2, observations().len());
    for (case, code, hint, org) in cases {
        let vault = Vault::new(true);
        let account = account(org);
        let register = recorded_reply(first(org, Value::Null), case);
        let catalog = StandIn::new(vec![listed(json!([])), register]);
        let mut args = vec!["--scope", SCOPE];
        if let Some(org) = org {
            args.extend(["--org", org]);
        }
        refused(vault.run(&account, &catalog, &args, None), code, hint);
        account.finish();
        catalog.finish();
    }
}

#[test]
fn entorhinal_rerun_with_both_grants_present_makes_no_duplicate() {
    // Both grants are already in place, so the CLI lists grants once and issues no
    // `grant` calls, but still exits 0 and reports the key.
    let vault = Vault::new(true);
    vault.with_grants(true, true);
    // Rows of other modules, one with a word in REACHES that this version doesn't know.
    vault.configure(
        "other_grants",
        json!([
            "reserved  sample  audience  cortexkit-account  account_identity  account  2026-12-17 09:59:04",
            "reserved  sample  a future kind of row"
        ]),
    );
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![listed(json!([
        success_reply("first-key-personal")["key"]
    ]))]);
    let output = vault.run(&account, &catalog, &["--scope", SCOPE], None);
    let stdout = success(output);
    assert!(
        stdout.contains("(already in place)"),
        "rerun should say the grant was already in place: {stdout}"
    );
    assert!(
        account.requests().is_empty(),
        "an already registered key must not start sign-in"
    );
    assert_eq!(catalog.requests().len(), 1);
    vault.assert_calls_already_granted(false);
    account.finish();
    catalog.finish();
}

#[test]
fn an_unreadable_grant_of_this_key_stops_before_any_catalog_request() {
    let vault = Vault::new(true);
    vault.configure(
        "other_grants",
        json!([format!(
            "reserved  entorhinal  exact  {KEY_ID}  sign  many  1970-01-01 00:00:00"
        )]),
    );
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![]);
    let output = vault.run(&account, &catalog, &["--scope", SCOPE], None);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Run `ck auth grants` by hand"));
    vault.assert_calls_already_granted(false);
    account.finish();
    catalog.finish();
}

#[test]
fn entorhinal_failing_grant_stops_before_any_catalog_request() {
    let vault = Vault::new(false);
    vault.fail_grant("read");
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![]);
    let output = vault.run(&account, &catalog, &["--scope", SCOPE], None);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("ck auth grant --principal reserved:entorhinal"),
        "grant failure must name the manual command: {stderr}"
    );
    assert!(
        stderr.contains("--selector signing:catalog-publisher:studio-9"),
        "grant failure must name the bare key id: {stderr}"
    );
    assert!(
        stderr.contains("--operation read"),
        "grant failure must name the failed operation: {stderr}"
    );
    assert!(
        account.requests().is_empty(),
        "a failing grant must not start sign-in"
    );
    assert!(
        catalog.requests().is_empty(),
        "a failing grant must stop before any catalog request"
    );
    account.finish();
    catalog.finish();
}

#[test]
fn a_vault_that_does_not_answer_stops_before_any_catalog_request() {
    let read = "ck auth grant --principal reserved:entorhinal --selector-kind exact --selector signing:catalog-publisher:studio-9 --operation read";
    for (verb, message) in [
        ("mint-signing-key", "The Credential Vault didn't sign"),
        ("grants", "Run `ck auth grants` by hand"),
        ("grant", read),
    ] {
        let vault = Vault::new(false);
        vault.hang(verb);
        let account = StandIn::new(vec![]);
        let catalog = StandIn::new(vec![]);
        let output = vault.run(&account, &catalog, &["--scope", SCOPE], None);
        assert_eq!(output.status.code(), Some(1), "{verb}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{verb}: {stderr}");
        let mark = vault.root.path().join("waited-without-a-limit");
        assert!(!mark.exists(), "{verb} outlived its limit");
        account.finish();
        catalog.finish();
    }
}

#[test]
fn entorhinal_grant_runs_before_already_registered_return() {
    // The vault starts with the key but no grants. Even though the scope already
    // lists the key and the CLI skips sign-in, it still grants first.
    let vault = Vault::new(true);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![listed(json!([
        success_reply("first-key-personal")["key"]
    ]))]);
    let output = vault.run(&account, &catalog, &["--scope", SCOPE], None);
    let stdout = success(output);
    assert!(!stdout.contains("(already in place)"));
    assert!(
        account.requests().is_empty(),
        "an already registered key must not start sign-in"
    );
    assert_eq!(catalog.requests().len(), 1);
    vault.assert_calls(false);
    account.finish();
    catalog.finish();
}

#[test]
fn at_scope_uses_the_bare_name_everywhere() {
    // `@studio-9` and `studio-9` register the same vault key and send identical
    // catalog requests; the bare name is used for the key id and all paths.
    for args in [["--scope", SCOPE], ["--scope", "@studio-9"]] {
        let vault = Vault::new(false);
        let account = account(None);
        let catalog = StandIn::new(vec![
            listed(json!([])),
            first(None, success_reply("first-key-personal")).status(201),
        ]);
        let stdout = success(vault.run(&account, &catalog, &args, None));
        assert!(stdout.contains(&format!("Vault key: {KEY_ID}")));
        assert!(stdout.contains("Catalog scope: studio-9"));
        assert!(!stdout.contains('@'));
        vault.assert_calls(true);
        assert_eq!(account.requests().len(), 2);
        assert_eq!(catalog.requests().len(), 2);
        assert_eq!(catalog.requests()[0].path, SCOPE_PATH);
        assert_eq!(catalog.requests()[1].path, FIRST_PATH);
        account.finish();
        catalog.finish();
    }
}

#[test]
fn at_scope_typos_are_refused_locally() {
    let vault = Vault::new(false);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![]);
    for (scope, hint) in [
        ("@@studio-9", "lowercase ASCII"),
        ("@", "lowercase ASCII"),
        ("@cortexkit", "certified offline"),
    ] {
        let output = vault.run(&account, &catalog, &["--scope", scope], None);
        assert_eq!(output.status.code(), Some(2), "{scope}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(hint),
            "{scope}"
        );
    }
    assert!(!vault.root.path().join("argv.jsonl").exists());
    assert!(account.requests().is_empty());
    assert!(catalog.requests().is_empty());
    account.finish();
    catalog.finish();
}

#[test]
fn unrecorded_refusals_show_next_steps_without_echoing_attestation() {
    for (status, code, field, hint) in [
        (
            400,
            "statement_invalid",
            Some(ATTESTATION),
            "Check the scope and organization arguments",
        ),
        (429, "rate_limited", None, "Wait 37 seconds (Retry-After)"),
        (503, "account_unavailable", None, "Try again later"),
        (503, "key_unavailable", None, "Try again later"),
    ] {
        let vault = Vault::new(true);
        let account = account(None);
        let mut register = first(None, refusal(code, field)).status(status);
        if status == 429 {
            register = register.header("Retry-After", "37");
        }
        let catalog = StandIn::new(vec![listed(json!([])), register]);
        refused(
            vault.run(&account, &catalog, &["--scope", SCOPE], None),
            code,
            hint,
        );
        account.finish();
        catalog.finish();
    }
}
