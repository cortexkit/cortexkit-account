#![cfg(feature = "test-seam")]

mod support;

use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_account_cli::{
    deletion::DeletionView,
    device_transcript::{MachineApprovalFingerprint, PairApprovalFingerprint},
    enrollment_state::{self, PairPending, PairRegistration, Pending},
    secret_file::write_secret_atomic,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use support::{
    deletion_vectors::{account as sample, ACCOUNT, CATALOG},
    platform,
    standin::{asking_for_links, StandIn, Step},
};

// Names the account of the enrolled test computer (`support::ACCOUNT`).
const ACCOUNT_JWT: &str = "fixture-header.eyJhY2NvdW50X2lkIjoiMDFLMDAwMDAwMDAwMDAwMDAwMDAwMDAwODAifQ.fixture-account-signature";
const ATTESTATION: &str = "fixture-first-attestation";
const APPLE_JWT: &str = "fixture-apple-account-jwt";
const APPLE_ATTESTATION: &str = "fixture-apple-attestation";
const EMAIL: &str = "deletion@example.invalid";
/// The account in the recorded email sign-in.
const EMAIL_ACCOUNT: &str = "01VPE31M48DVYXCTTN8QJ6094W";
/// The account in the recorded GitHub sign-in.
const GITHUB_ACCOUNT: &str = "01KDY02188DE1E710000000007";
const WORKER: &str = "worker.account.jwt";
const DELETION_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FA9";
/// The deletion in the recorded replies to an email sign-in.
const RECORDED_DELETION_ID: &str = "01VPE31M48RW7G2HZ2G29RDQGW";
const SECOND_DELETION_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAF";
const NOTICE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAB";
const DELETED_KEY: &str = "signing:ck-account-machine:2";
const OLDER_KEY: &str = "signing:ck-account-machine:1";
const LOOKALIKE: &str = "signing:ck-account-machine:02";
const OTHER_KEY: &str = "signing:catalog-publisher:sample";

#[test]
fn account_deletion_fixtures_match_recorded_bytes() {
    for (bytes, sha256) in [
        (
            ACCOUNT,
            "30fdb48bbcb91f52439990e7788865392b69bc58f11d2d3a1617a02ea3639d08",
        ),
        (
            CATALOG,
            "e0c41bf32a861f3e3f88e9feafc61aa4e273f571915522e6685d606accdc5062",
        ),
    ] {
        assert_eq!(format!("{:x}", Sha256::digest(bytes)), sha256);
    }
}

struct Home {
    root: tempfile::TempDir,
    vault: PathBuf,
}

impl Home {
    fn new() -> Self {
        let root = platform::tempdir();
        let vault =
            platform::native_vault(root.path(), json!({"mode":"machine", "seed":support::SEED}));
        Self { root, vault }
    }

    fn account_dir(&self) -> PathBuf {
        self.root.path().join("cortexkit/account")
    }

    fn enrolled(keys: &[&str]) -> Self {
        let home = Self::new();
        let mut machine = support::machine();
        machine.vault_key_id = Some(DELETED_KEY.into());
        machine
            .save(&home.account_dir().join("machine.json"))
            .unwrap();
        fs::write(
            home.root.path().join("key-present"),
            json!(keys).to_string(),
        )
        .unwrap();
        home
    }

    fn keys(&self) -> Value {
        serde_json::from_slice(&fs::read(self.root.path().join("key-present")).unwrap()).unwrap()
    }

    fn run(&self, server: &StandIn, args: &[&str], tty: bool, input: &str) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command.args(["--no-browser", "--base-url", &server.base]);
        command
            .args(args)
            .env(platform::STATE_ENV, self.root.path())
            .env("CK_AUTH_BIN", &self.vault)
            // No Connected Devices answers here, also if this computer has a real one.
            .env("CK_BIN", self.root.path().join("absent-ck"));
        command.env("CK_ACCOUNT_TEST_SYSTEM_NAME", "Vector workstation");
        command.env_remove("CK_ACCOUNT_TEST_ASSUME_TTY");
        if tty {
            command.env("CK_ACCOUNT_TEST_ASSUME_TTY", "1");
        }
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
        let output = child.wait_with_output().unwrap();
        let text = text(&output);
        for secret in [
            ACCOUNT_JWT,
            ATTESTATION,
            APPLE_JWT,
            APPLE_ATTESTATION,
            WORKER,
            support::PUBLIC,
            support::SEED,
        ] {
            assert!(!text.contains(secret), "printed a credential");
        }
        for name in ["completed-verify", "completed-poll"] {
            let (bearer, attestation) = completed_credentials(name);
            assert!(!text.contains(&bearer), "printed a recorded bearer");
            assert!(
                !text.contains(&attestation),
                "printed a recorded attestation"
            );
        }
        output
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn assert_exit(out: &Output, code: i32) {
    assert_eq!(out.status.code(), Some(code), "{}", text(out));
}

fn assert_line(out: &Output, fragment: &str) {
    assert!(
        text(out).contains(fragment),
        "missing {fragment:?}: {}",
        text(out)
    );
}

fn view(state: &str, cancel_reason: Option<&str>, hold: Option<&str>) -> Value {
    json!({
        "deletion_id": DELETION_ID, "account": support::ACCOUNT, "state": state,
        "state_version": if state == "cancelled" {"2"} else {"1"},
        "created_at_ms": "1796677200000", "execute_after_ms": "1796850000000",
        "automatic_hold": hold, "requested_method": "email", "cancel_reason": cancel_reason
    })
}

fn create_reply(state: &str, apple: &str, hold: Option<&str>) -> Value {
    json!({"status":state, "deletion":view(state, None, hold), "apple_revocation":apple})
}

fn deletion_probe() -> Step {
    Step::new("GET", "/v1/machine/deletion", Value::Null)
        .refusal(401, "auth_failed")
        .expect(|request| {
            assert!(request.bearer().is_none());
            assert!(request.header("CK-Step-Up").is_none());
            assert!(request.raw_body.is_empty());
        })
}

fn email_sign_in() -> Vec<Step> {
    vec![
        deletion_probe(),
        Step::new(
            "POST",
            "/v1/login/email/start",
            json!({"status":"sent", "login_handle":"fixture-email-flow"}),
        )
        .expect(|r| assert_eq!(r.body(), &json!({"intent":"account_delete", "email":EMAIL}))),
        sample("completed-verify").step().expect(|r| {
            assert_eq!(
                r.body(),
                &json!({"login_handle":"fixture-email-flow", "code":"12345678"})
            )
        }),
    ]
}

fn apple_sign_in() -> [Step; 2] {
    [
        Step::new("POST", "/v1/login/apple/start", json!({"authorize_url":"https://appleid.apple.com/auth/authorize?client_id=io.cortexkit.account&redirect_uri=https%3A%2F%2Faccount.cortexkit.io%2Fv1%2Flogin%2Fapple%2Fcallback&response_type=code+id_token&scope=name+email&response_mode=form_post&state=fixture-apple-flow&nonce=fixture-nonce", "login_handle":"fixture-apple-flow"}))
            .expect(|r| assert_eq!(r.body(), &json!({"intent":"account_delete"}))),
        Step::new("POST", "/v1/login/verify", json!({"status":"complete", "account_jwt":APPLE_JWT, "attestation":APPLE_ATTESTATION}))
            .expect(|r| assert_eq!(r.body(), &json!({"login_handle":"fixture-apple-flow", "code":"23456789"}))),
    ]
}

fn completed_credentials(name: &str) -> (String, String) {
    let reply: Value = serde_json::from_str(&sample(name).reply.body).unwrap();
    (
        reply["account_jwt"].as_str().unwrap().into(),
        reply["attestation"].as_str().unwrap().into(),
    )
}

/// The recorded reply `name`, about `account`. The sign-ins and the deletions were recorded in
/// different accounts, but the service answers about the account of the sign-in.
fn recorded_about(account: &str, name: &str, step: Step) -> Step {
    let reply = &sample(name).reply;
    let mut body: Value = serde_json::from_str(&reply.body).unwrap();
    assert!(body["deletion"]["account"].is_string(), "{name}");
    body["deletion"]["account"] = json!(account);
    reply.apply(step).raw_reply(body.to_string())
}

fn email_post() -> Step {
    deletion_post(completed_credentials("completed-verify"), Value::Null)
}

fn apple_post() -> Step {
    // The recorded call is from before the service took this member.
    deletion_call(
        (
            completed_credentials("completed-verify").0,
            APPLE_ATTESTATION.into(),
        ),
        json!({"attach_to": RECORDED_DELETION_ID}),
        Value::Null,
    )
}

fn deletion_post(credentials: (String, String), reply: Value) -> Step {
    assert_eq!(
        sample("request-pending").request.body.as_deref(),
        Some("{}")
    );
    deletion_call(credentials, json!({}), reply)
}

fn deletion_call((bearer, attestation): (String, String), body: Value, reply: Value) -> Step {
    Step::new("POST", "/v1/account/deletion", reply).expect(move |r| {
        assert!(r.bearer() == Some(&bearer), "wrong deletion bearer");
        assert!(
            r.header("CK-Step-Up") == Some(&attestation),
            "wrong deletion attestation"
        );
        assert_eq!(r.header("content-type"), Some("application/json"));
        assert_eq!(r.raw_body, body.to_string());
    })
}

fn email_delete(home: &Home, server: &StandIn, input: &str) -> Output {
    home.run(
        server,
        &["delete", "--method", "email", "--email", EMAIL],
        true,
        input,
    )
}

#[test]
fn deletion_without_a_terminal_is_refused_without_http() {
    let home = Home::new();
    let server = StandIn::new(vec![]);
    let out = home.run(&server, &["delete"], false, "delete\n");
    assert_exit(&out, 1);
    assert_line(&out, "requires a terminal");
    assert!(server.requests().is_empty());
    server.finish();
}

fn passkey_sign_in(reply: Value) -> Vec<Step> {
    vec![
        deletion_probe(),
        Step::new("POST", "/v1/login/passkey/prepare", Value::Null)
            .expect(|r| assert_eq!(r.body(), &json!({"intent":"account_delete", "mode":"authenticate"})))
            .reply_with(|r| json!({
                "login_handle":"fixture-passkey", "mode":"authenticate",
                "browser_url":format!("http://{}/login/passkey#fixture-passkey", r.header("host").unwrap()),
            })),
        Step::new("POST", "/v1/login/verify", reply)
            .expect(|r| assert_eq!(r.body(), &json!({"login_handle":"fixture-passkey", "code":"12345678"}))),
    ]
}

fn signed_in(account_jwt: &str) -> Value {
    json!({"status":"complete", "account_jwt":account_jwt, "attestation":ATTESTATION})
}

const OTHER_ACCOUNT_LINE: &str =
    "This computer has a different account ID saved: 01K00000000000000000000080. That account will not be deleted.";

/// The sign-in decides which account is deleted, so the person sees that account, and where
/// this computer is, before anything is sent.
#[test]
fn the_account_is_named_before_the_question_and_nothing_is_sent_without_the_word() {
    for (home, line) in [
        (Home::enrolled(&[DELETED_KEY]), OTHER_ACCOUNT_LINE),
        (
            Home::new(),
            "By its own record, this computer isn't signed in to any account.",
        ),
    ] {
        for answer in ["", "\n", "y\n", "Delete\n"] {
            let server = StandIn::new(email_sign_in());
            let out = email_delete(&home, &server, &format!("12345678\n{answer}"));
            assert_exit(&out, 1);
            assert_line(&out, "not confirmed. Nothing was deleted.");
            let shown = String::from_utf8_lossy(&out.stdout);
            let at = |fragment: &str| {
                shown
                    .find(fragment)
                    .expect("expected confirmation text was missing")
            };
            let account = at(&format!(
                "You signed in with the email address {EMAIL}. This deletes account {EMAIL_ACCOUNT}."
            ));
            assert!(account < at(line) && at(line) < at("Type delete to continue: "));
            assert_eq!(server.requests().len(), 3, "only the sign-in was sent");
            server.finish();
        }
    }
}

#[test]
fn an_account_that_cannot_be_named_is_not_deleted() {
    let home = Home::new();
    let server = StandIn::new(passkey_sign_in(signed_in("fixture-unreadable-jwt")));
    let out = home.run(
        &server,
        &["delete", "--method", "passkey"],
        true,
        "12345678\ndelete\n",
    );
    assert_exit(&out, 1);
    assert!(!text(&out).contains("Type delete"));
    server.finish();
}

/// `delete --cancel` uses this computer's key, so it is advice only for this computer's account.
/// The key can have been removed since, so another way is always named, too.
#[test]
fn the_result_names_the_account_and_a_way_to_cancel_that_works_for_it() {
    let email_jwt = completed_credentials("completed-verify").0;
    for (jwt, account, record, cancel) in [
        (
            ACCOUNT_JWT,
            support::ACCOUNT,
            "This matches the account ID saved on this computer.",
            "To cancel, run `ck account delete --cancel` on this computer. If that fails, run it on another computer that is in this account, or use the link in the email about this deletion.",
        ),
        (
            email_jwt.as_str(),
            EMAIL_ACCOUNT,
            OTHER_ACCOUNT_LINE,
            "To cancel, use the link in the email about this deletion, or run `ck account delete --cancel` on a computer that is in this account.",
        ),
    ] {
        let home = Home::enrolled(&[DELETED_KEY]);
        let mut reply = create_reply("pending", "none", None);
        reply["deletion"]["requested_method"] = json!("passkey");
        reply["deletion"]["account"] = json!(account);
        let mut steps = passkey_sign_in(signed_in(jwt));
        steps.push(deletion_post((jwt.into(), ATTESTATION.into()), reply));
        let server = StandIn::new(steps);
        let out = home.run(
            &server,
            &["delete", "--method", "passkey"],
            true,
            "12345678\ndelete\n",
        );
        assert_exit(&out, 0);
        assert_line(&out, "You signed in with a passkey.");
        assert!(text(&out).contains(record), "wrong saved-account comparison");
        assert_line(
            &out,
            &format!("Account {account}:\nAccount deletion is pending"),
        );
        assert_line(&out, cancel);
        server.finish();
    }
}

/// An answer about another account proves nothing about the one that the person confirmed. So it
/// is neither a success nor a reason to go on with the Apple step.
#[test]
fn an_answer_about_another_account_confirms_nothing() {
    let home = Home::enrolled(&[DELETED_KEY]);
    let mut reply = create_reply("pending", "offered", None);
    reply["deletion"]["account"] = json!(EMAIL_ACCOUNT);
    let mut steps = passkey_sign_in(signed_in(ACCOUNT_JWT));
    steps.push(deletion_post(
        (ACCOUNT_JWT.into(), ATTESTATION.into()),
        reply,
    ));
    let server = StandIn::new(steps);
    let out = home.run(
        &server,
        &["delete", "--method", "passkey"],
        true,
        "12345678\ndelete\ny\n23456789\n",
    );
    assert_exit(&out, 1);
    assert_line(&out, "the result isn't confirmed");
    assert_line(
        &out,
        &format!(
            "run `ck account status` on a computer that is in account {}",
            support::ACCOUNT
        ),
    );
    for missing in ["Account deletion is pending", "Sign in with Apple"] {
        assert!(!text(&out).contains(missing), "{}", text(&out));
    }
    assert_eq!(server.requests().len(), 4);
    server.finish();
}

#[test]
fn old_server_stops_deletion_before_sign_in_and_refuses_cancel_as_unavailable() {
    let home = Home::new();
    let server = StandIn::new(vec![deletion_probe().refusal(404, "not_found")]);
    let out = email_delete(&home, &server, "delete\n");
    assert_exit(&out, 13);
    assert_line(
        &out,
        "Account deletion isn't available on the account service yet. Nothing was changed.",
    );
    assert_eq!(
        server.requests().len(),
        1,
        "no sign-in must start on this server"
    );
    server.finish();

    let home = Home::enrolled(&[DELETED_KEY]);
    let mut steps = exchange_steps();
    steps.push(cancel_step(Value::Null).refusal(404, "not_found"));
    let server = StandIn::new(steps);
    let out = home.run(&server, &["delete", "--cancel"], false, "");
    assert_exit(&out, 13);
    assert_line(
        &out,
        "Account deletion isn't available on the account service yet. Nothing was changed.",
    );
    server.finish();
}

#[test]
fn lost_create_reply_reuses_the_creating_attestation_once() {
    let home = Home::new();
    let mut steps = email_sign_in();
    steps.push(email_post().disconnect());
    steps.push(recorded_about(
        EMAIL_ACCOUNT,
        "request-repeat-same-attestation",
        email_post(),
    ));
    let server = StandIn::new(steps);
    let out = email_delete(&home, &server, "12345678\ndelete\n\n");
    assert_exit(&out, 0);
    for fragment in [
        "48 hours",
        "pending",
        "not before ",
        "time moves once the last hold clears",
        "email code",
        "ck account delete --cancel",
    ] {
        assert_line(&out, fragment);
    }
    let requests = server.requests();
    assert_eq!(
        requests.len(),
        5,
        "one probe, one sign-in and exactly one replay"
    );
    assert_eq!(
        requests[3].header("CK-Step-Up"),
        requests[4].header("CK-Step-Up")
    );
    server.finish();
}

/// `forget` clears only this computer's own record. So its command is advice only for a computer
/// that is in the deleted account, or that has an unfinished request there.
#[test]
fn deleted_response_is_terminal_and_is_not_retried() {
    for (record, advised) in [
        ("none", false),
        ("another account", false),
        ("this account", true),
        ("a request of this account", true),
    ] {
        let home = if record == "none" {
            Home::new()
        } else {
            Home::enrolled(&[DELETED_KEY])
        };
        let mut steps = email_sign_in();
        steps.push(sample("request-account-deleted").reply.apply(email_post()));
        let server = StandIn::new(steps);
        if record.ends_with("this account") {
            let mut machine = support::machine();
            machine.vault_key_id = Some(DELETED_KEY.into());
            machine.account = EMAIL_ACCOUNT.into();
            if record != "this account" {
                machine.key_id = None;
                let request = saved_request(&server.base, EMAIL_ACCOUNT, false);
                enrollment_state::save(&home.account_dir().join("enrollment.json"), &request)
                    .unwrap();
            }
            machine
                .save(&home.account_dir().join("machine.json"))
                .unwrap();
        }
        let out = email_delete(&home, &server, "12345678\ndelete\n");
        assert_eq!(
            server.requests().len(),
            4,
            "account_deleted must not be retried"
        );
        assert_exit(&out, 5);
        assert_line(&out, "no longer exists");
        assert_eq!(
            text(&out).contains("ck account forget"),
            advised,
            "{record}: {}",
            text(&out)
        );
        server.finish();
    }

    // The sign-in itself can say it, before anybody knows the account.
    let mut steps = email_sign_in();
    let refused = steps.pop().unwrap();
    steps.push(Step::new("POST", refused.path, Value::Null).refusal(403, "account_deleted"));
    let server = StandIn::new(steps);
    let out = email_delete(&Home::new(), &server, "12345678\ndelete\n");
    assert_exit(&out, 5);
    assert!(!text(&out).contains("ck account forget"), "{}", text(&out));
    server.finish();
}

#[test]
fn deletion_request_refusals_have_distinct_messages_and_exit_codes() {
    let home = Home::new();
    let recorded = [
        ("request-step-up-required", 8, "fresh sign-in"),
        (
            "request-org-admin-required",
            9,
            "01KDY02188DE1E710000000010",
        ),
        ("request-approval-unavailable", 11, "60 seconds"),
        ("request-rate-limited", 12, "75355 seconds"),
    ];
    let malformed = [
        (
            503,
            json!({"error":"approval_unavailable", "retry_after_s":"27"}),
        ),
        (403, json!({"error":"account_deleted", "extra":null})),
    ];
    let cases = recorded
        .into_iter()
        .map(|(name, code, message)| (sample(name).reply.apply(email_post()), code, message))
        .chain(malformed.into_iter().map(|(status, reply)| {
            (
                deletion_post(completed_credentials("completed-verify"), reply).status(status),
                1,
                "invalid deletion response",
            )
        }));
    for (step, code, message) in cases {
        let mut steps = email_sign_in();
        steps.push(step);
        let server = StandIn::new(steps);
        let out = email_delete(&home, &server, "12345678\ndelete\n");
        assert_exit(&out, code);
        assert_line(&out, message);
        if code == 9 {
            assert_line(
                &out,
                "dissolve the organizations or remove their other members",
            );
            assert!(!text(&out).contains("hand over"));
        }
        server.finish();
    }
}

#[test]
fn github_poll_accepts_closed_deletion_completion_and_reports_immediate_erasure() {
    let home = Home::new();
    let server = StandIn::new(vec![
        deletion_probe(),
        Step::new("POST", "/v1/login/start", json!({"login_handle":"fixture-browser-flow", "verification_uri":"https://github.com/login/device", "user_code":"ABCD-EFGH", "expires_in":90, "interval":1}))
            .expect(|r| assert_eq!(r.body(), &json!({"method":"github", "intent":"account_delete"}))),
        sample("completed-poll").step()
            .expect(|r| assert_eq!(r.body(), &json!({"login_handle":"fixture-browser-flow"}))),
        recorded_about(GITHUB_ACCOUNT, "request-erasing", deletion_post(completed_credentials("completed-poll"), Value::Null)),
    ]);
    let out = home.run(&server, &["delete", "--method", "github"], true, "delete\n");
    assert_exit(&out, 0);
    assert_line(&out, "deleted at once");
    assert!(!text(&out).contains("Account deletion is pending"));
    server.finish();
}

#[test]
fn passkey_prepare_uses_deletion_intent_and_verify_rejects_an_extra_member() {
    let home = Home::new();
    for (extra, code) in [(false, 0), (true, 1)] {
        let mut reply = signed_in(ACCOUNT_JWT);
        if extra {
            reply["extra"] = Value::Null;
        }
        let mut steps = passkey_sign_in(reply);
        if !extra {
            let mut reply = create_reply("pending", "none", Some("security_email_unavailable"));
            reply["deletion"]["requested_method"] = json!("passkey");
            steps.push(deletion_post(
                (ACCOUNT_JWT.into(), ATTESTATION.into()),
                reply,
            ));
        }
        let server = StandIn::new(steps);
        let out = home.run(
            &server,
            &["delete", "--method", "passkey"],
            true,
            "12345678\ndelete\n",
        );
        assert_exit(&out, code);
        if extra {
            assert_line(&out, "invalid deletion sign-in reply");
            assert_eq!(server.requests().len(), 3);
        } else {
            assert_line(&out, "The security email hasn't been sent yet");
            assert_line(&out, "time moves once the last hold clears");
        }
        server.finish();
    }
}

#[test]
fn skipped_apple_step_explains_manual_unlink() {
    let home = Home::new();
    let mut steps = email_sign_in();
    steps.push(recorded_about(
        EMAIL_ACCOUNT,
        "request-pending",
        email_post(),
    ));
    let server = StandIn::new(steps);
    let out = email_delete(&home, &server, "12345678\ndelete\n\n");
    assert_exit(&out, 0);
    assert_line(
        &out,
        "last email explains how to remove CortexKit in your Apple ID settings",
    );
    server.finish();
}

/// What the account has now, as the person who signed in for the deletion reads it.
fn person_read(deletion: Value, apple: &str) -> Step {
    let bearer = completed_credentials("completed-verify").0;
    Step::new(
        "GET",
        "/v1/account/deletion",
        json!({"deletion":deletion, "apple_revocation":apple}),
    )
    .expect(move |r| {
        assert!(r.bearer() == Some(&bearer), "wrong deletion bearer");
        assert!(r.header("CK-Step-Up").is_none());
        assert!(r.raw_body.is_empty());
    })
}

fn still_waits() -> Value {
    let mut deletion = view("pending", None, Some("coverage_incomplete"));
    deletion["account"] = json!(EMAIL_ACCOUNT);
    deletion["deletion_id"] = json!(RECORDED_DELETION_ID);
    deletion
}

fn cancelled_meanwhile() -> Value {
    let mut deletion = view("cancelled", Some("requested"), None);
    deletion["account"] = json!(EMAIL_ACCOUNT);
    deletion["deletion_id"] = json!(RECORDED_DELETION_ID);
    deletion
}

/// A deletion that waits, and an Apple sign-in for it.
fn up_to_the_apple_step() -> Vec<Step> {
    let mut steps = email_sign_in();
    steps.push(recorded_about(
        EMAIL_ACCOUNT,
        "request-pending",
        email_post(),
    ));
    steps.extend(apple_sign_in());
    steps
}

const WITH_APPLE: &str = "12345678\ndelete\ny\n23456789\n";

#[test]
fn apple_attachment_uses_first_bearer_and_apple_attestation() {
    let home = Home::new();
    let mut steps = up_to_the_apple_step();
    steps.push(person_read(still_waits(), "offered"));
    steps.push(recorded_about(
        EMAIL_ACCOUNT,
        "request-apple-second-call",
        apple_post(),
    ));
    let server = StandIn::new(steps);
    let out = email_delete(&home, &server, WITH_APPLE);
    assert_exit(&out, 0);
    assert_line(&out, "Apple link will be removed automatically");
    server.finish();

    // An answer about another deletion says nothing about the Apple link of the first one.
    let mut another = still_waits();
    another["deletion_id"] = json!(SECOND_DELETION_ID);
    let reply = json!({"status": "pending", "deletion": another, "apple_revocation": "ready"});
    let mut steps = up_to_the_apple_step();
    steps.push(person_read(still_waits(), "offered"));
    steps.push(apple_post().raw_reply(reply.to_string()));
    let server = StandIn::new(steps);
    let out = email_delete(&home, &server, WITH_APPLE);
    assert_exit(&out, 0);
    assert_line(&out, "The one shown above is another one.");
    assert_line(&out, "The Apple step could not be confirmed.");
    assert!(
        !text(&out).contains("will be removed automatically"),
        "{}",
        text(&out)
    );
    server.finish();
}

/// The second call would start a new deletion if the first one was cancelled during the Apple
/// sign-in, for example with the link in the email.
#[test]
fn the_apple_step_never_starts_a_deletion_again() {
    let stopped = "So the Apple step was stopped. It started no new deletion.";
    let mut another = still_waits();
    another["deletion_id"] = json!(SECOND_DELETION_ID);
    let mut elsewhere = still_waits();
    elsewhere["account"] = json!(support::ACCOUNT);
    for (step, lines, missing) in [
        (
            person_read(cancelled_meanwhile(), "none"),
            vec![stopped, "was cancelled. Nothing is pending."],
            "Account deletion is pending",
        ),
        (
            person_read(Value::Null, "none"),
            vec![stopped, "run `ck account delete` again"],
            "Account deletion is pending",
        ),
        (
            person_read(another, "offered"),
            vec![stopped, "The deletion shown above is another one."],
            "run `ck account delete` again",
        ),
        // Without an answer about this account nobody knows whether the deletion still waits.
        (
            person_read(elsewhere, "offered"),
            vec!["didn't confirm that this deletion still waits"],
            "will be removed automatically",
        ),
        (
            person_read(Value::Null, "none").disconnect(),
            vec![
                "didn't confirm that this deletion still waits",
                "last email explains",
            ],
            "will be removed automatically",
        ),
    ] {
        let home = Home::new();
        let mut steps = up_to_the_apple_step();
        steps.push(step);
        let server = StandIn::new(steps);
        let out = email_delete(&home, &server, WITH_APPLE);
        assert_exit(&out, 0);
        for line in lines {
            assert_line(&out, line);
        }
        assert!(!text(&out).contains(missing), "{}", text(&out));
        let posts = server
            .requests()
            .iter()
            .filter(|request| request.path == "/v1/account/deletion" && request.method == "POST")
            .count();
        assert_eq!(posts, 1, "a second request starts a new deletion");
        server.finish();
    }
}

#[test]
fn a_deletion_that_ended_just_before_the_apple_call_is_explained() {
    let home = Home::new();
    let mut steps = up_to_the_apple_step();
    steps.push(person_read(still_waits(), "offered"));
    steps.push(apple_post().refusal(409, "deletion_not_pending"));
    steps.push(person_read(cancelled_meanwhile(), "none"));
    let server = StandIn::new(steps);
    let out = email_delete(&home, &server, WITH_APPLE);
    assert_exit(&out, 0);
    assert_line(&out, "It started no new deletion.");
    assert_line(&out, "Nothing is pending.");
    server.finish();

    // It has started instead of being cancelled. Then there is nothing to ask for again.
    let mut steps = up_to_the_apple_step();
    steps.push(person_read(still_waits(), "offered"));
    steps.push(apple_post().refusal(409, "deletion_not_pending"));
    steps.push(person_read(Value::Null, "none").refusal(403, "account_deleted"));
    let server = StandIn::new(steps);
    let out = email_delete(&home, &server, WITH_APPLE);
    assert_exit(&out, 5);
    assert_line(&out, "no longer exists");
    assert!(
        !text(&out).contains("run `ck account delete` again"),
        "{}",
        text(&out)
    );
    server.finish();

    // A service that doesn't know the member refuses the whole call. The deletion still waits.
    let mut steps = up_to_the_apple_step();
    steps.push(person_read(still_waits(), "offered"));
    steps.push(apple_post().refusal(400, "invalid_request"));
    let server = StandIn::new(steps);
    let out = email_delete(&home, &server, WITH_APPLE);
    assert_exit(&out, 1);
    assert_line(&out, "Account deletion is pending");
    assert_line(&out, "last email explains");
    server.finish();
}

#[test]
fn lost_apple_reply_reads_once_instead_of_replaying_the_attestation() {
    let home = Home::new();
    for (read, fragment) in [
        (
            recorded_about(
                EMAIL_ACCOUNT,
                "person-read-pending",
                person_read(Value::Null, "none"),
            ),
            "Apple link will be removed automatically",
        ),
        (
            person_read(still_waits(), "offered"),
            "Apple link was not attached",
        ),
        (
            person_read(Value::Null, "none").disconnect(),
            "Apple step could not be confirmed",
        ),
    ] {
        let mut steps = up_to_the_apple_step();
        steps.push(person_read(still_waits(), "offered"));
        steps.push(apple_post().disconnect());
        steps.push(read);
        let server = StandIn::new(steps);
        let out = email_delete(&home, &server, WITH_APPLE);
        assert_exit(&out, 0);
        assert_line(&out, fragment);
        assert_line(&out, "Account deletion is pending");
        assert_eq!(server.requests().len(), 9);
        server.finish();
    }
}

fn exchange_steps() -> Vec<Step> {
    ["/v1/machine/token/challenge", "/v1/machine/token"]
        .into_iter()
        .map(|path| {
            Step::new("POST", path, Value::Null)
                .reply_with(move |r| support::account_reply(path, r.body()))
        })
        .collect()
}

fn cancel_step(reply: Value) -> Step {
    Step::new("POST", "/v1/machine/deletion/cancel", reply).expect(|r| {
        assert_eq!(r.bearer(), Some(WORKER));
        assert!(r.header("CK-Step-Up").is_none());
        assert_eq!(r.header("content-type"), Some("application/json"));
        assert_eq!(r.body(), &json!({}));
    })
}

#[test]
fn computer_cancel_is_unsigned_and_reports_cancellation_or_refusal() {
    let home = Home::enrolled(&[DELETED_KEY]);
    for (step, code, fragment) in [
        (
            recorded_about(
                support::ACCOUNT,
                "computer-cancel-pending",
                cancel_step(Value::Null),
            ),
            0,
            "was cancelled. Nothing is pending.",
        ),
        // The recorded reply is about another account than this computer's.
        (
            sample("computer-cancel-pending")
                .reply
                .apply(cancel_step(Value::Null)),
            1,
            "the result isn't confirmed",
        ),
        (
            sample("computer-cancel-cancelled")
                .reply
                .apply(cancel_step(Value::Null)),
            10,
            "no pending deletion to cancel",
        ),
        (
            sample("computer-cancel-null")
                .reply
                .apply(cancel_step(Value::Null)),
            10,
            "no pending deletion to cancel",
        ),
        (
            cancel_step(Value::Null).refusal(403, "device_pending"),
            1,
            "waiting for approval",
        ),
        (
            cancel_step(Value::Null).refusal(403, "account_deleted"),
            5,
            "no longer exists",
        ),
    ] {
        let mut steps = exchange_steps();
        steps.push(step);
        let server = StandIn::new(steps);
        let out = home.run(&server, &["delete", "--cancel"], false, "");
        assert_exit(&out, code);
        assert_line(&out, fragment);
        assert!(
            text(&out).contains(&format!(
                "This computer has account ID {} saved. Trying to cancel deletion of that account.",
                support::ACCOUNT
            )),
            "the cancellation must name the saved account without claiming membership"
        );
        // After a failure, and unless the account is gone, the person reads the other ways.
        assert_eq!(
            text(&out).contains(OTHER_WAYS_TO_CANCEL),
            !matches!(code, 0 | 5)
        );
        server.finish();
    }
}

const OTHER_WAYS_TO_CANCEL: &str = "run `ck account delete --cancel` on another computer that is in the same account, or use the link in the email about the deletion.";

/// The record of a removed computer still names its account, but its key can't cancel anything
/// any more. Neither can a computer without a record.
#[test]
fn a_computer_that_cannot_cancel_names_the_other_ways() {
    let removed = Home::enrolled(&[DELETED_KEY]);
    let refusal = Step::new("POST", "/v1/machine/token/challenge", Value::Null)
        .refusal(401, "machine_revoked");
    for (home, steps) in [(removed, vec![refusal]), (Home::new(), vec![])] {
        let server = StandIn::new(steps);
        let out = home.run(&server, &["delete", "--cancel"], false, "");
        assert_exit(&out, 1);
        assert_line(&out, OTHER_WAYS_TO_CANCEL);
        server.finish();
    }
}

fn status_steps() -> Vec<Step> {
    let mut steps = exchange_steps();
    steps.extend([
        Step::new("GET", "/v1/machine/account", json!({"account_id":support::ACCOUNT, "created_at_ms":1796677200000_u64, "methods":[]})),
        Step::new("GET", "/v1/machine/keys", json!({"keys":[{
            "key_id":support::MACHINE_ID, "label":"Test computer", "created_at_ms":1796677200000_u64,
            "last_used_at_ms":null, "revoked_at_ms":null, "public_key":support::PUBLIC,
            "fingerprint":"21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9"
        }]})),
    ]);
    steps
}

#[test]
fn status_shows_pending_and_both_cancellation_reasons_in_text_and_json() {
    let home = Home::enrolled(&[DELETED_KEY]);
    let status_path = "/v1/machine/deletion";
    for (recorded, fallback, fragment) in [
        (Some("computer-read-pending"), Value::Null, "not before "),
        (
            Some("computer-read-cancelled"),
            Value::Null,
            "was cancelled. Nothing is pending.",
        ),
        (
            None,
            view("pending", None, Some("security_email_unavailable")),
            "The security email hasn't been sent yet",
        ),
        (
            None,
            view("cancelled", Some("org_admin_required"), None),
            "only admin",
        ),
    ] {
        let deletion = recorded.map_or_else(
            || fallback.clone(),
            |name| {
                let reply: Value = serde_json::from_str(&sample(name).reply.body).unwrap();
                let mut deletion = reply["deletion"].clone();
                deletion["account"] = json!(support::ACCOUNT);
                deletion
            },
        );
        for json in [false, true] {
            let mut steps = status_steps();
            let step = recorded.map_or_else(
                || Step::new("GET", status_path, json!({"deletion":fallback})),
                |name| {
                    let step = Step::new("GET", status_path, Value::Null);
                    recorded_about(support::ACCOUNT, name, step)
                },
            );
            steps.push(step.expect(|r| {
                assert_eq!(r.bearer(), Some(WORKER));
                assert!(r.header("CK-Step-Up").is_none());
                assert!(r.raw_body.is_empty());
            }));
            let server = StandIn::new(asking_for_links(steps, json));
            let args = if json {
                &["status", "--json"][..]
            } else {
                &["status"][..]
            };
            let out = home.run(&server, args, false, "");
            assert_exit(&out, 0);
            if json {
                let report: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(report["deletion"], deletion);
            } else {
                assert_line(&out, fragment);
                if deletion["state"] == "pending" {
                    assert_line(&out, "ck account delete --cancel");
                    assert_line(&out, "time moves once the last hold clears");
                }
            }
            server.finish();
        }
    }
}

/// The recorded deletion is about another account than this computer's. The command to cancel
/// one works only on this computer's own account, so nothing is shown that could name it.
#[test]
fn status_shows_no_deletion_of_another_account() {
    let home = Home::enrolled(&[DELETED_KEY]);
    for json in [false, true] {
        let mut steps = status_steps();
        steps.push(sample("computer-read-pending").step());
        let server = StandIn::new(asking_for_links(steps, json));
        let args = if json {
            &["status", "--json"][..]
        } else {
            &["status"][..]
        };
        let out = home.run(&server, args, false, "");
        assert_exit(&out, 0);
        assert!(!text(&out).contains("--cancel"), "{}", text(&out));
        if json {
            let report: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(report["deletion"], Value::Null);
            assert_eq!(report["error"]["code"], "deletion_status_unavailable");
        } else {
            assert_line(&out, "Deletion status: unavailable");
        }
        server.finish();
    }
}

#[test]
fn status_reports_no_deletion_for_the_recorded_null_view() {
    let home = Home::enrolled(&[DELETED_KEY]);
    let mut steps = status_steps();
    steps.push(sample("computer-read-null").step());
    let server = StandIn::new(steps);
    let out = home.run(&server, &["status", "--json"], false, "");
    assert_exit(&out, 0);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report.get("deletion"), Some(&Value::Null));
    server.finish();
}

#[test]
fn status_stops_on_account_deleted_at_every_account_service_boundary() {
    let home = Home::enrolled(&[DELETED_KEY]);
    for (index, reply) in [
        deleted_challenge(),
        sample("machine-token-account-deleted").step(),
        sample("machine-account-account-deleted").step(),
        Step::new("GET", "/v1/machine/keys", Value::Null).refusal(403, "account_deleted"),
        Step::new("GET", "/v1/machine/deletion", Value::Null).refusal(403, "account_deleted"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut steps = status_steps();
        steps.truncate(index);
        steps.push(reply);
        let server = StandIn::new(steps);
        let out = home.run(&server, &["status", "--json"], false, "");
        assert_exit(&out, 5);
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["signed_in"], false);
        assert_eq!(report["error"]["code"], "account_deleted");
        assert_eq!(report["computer"], Value::Null);
        assert_line(&out, "ck account forget");
        assert_eq!(server.requests().len(), index + 1);
        server.finish();
    }
    let server = StandIn::new(vec![deleted_challenge()]);
    let out = home.run(&server, &["status"], false, "");
    assert_exit(&out, 5);
    assert_line(&out, "account no longer exists");
    server.finish();
}

#[test]
fn recorded_opt_in_inbox_shows_a_cancelled_deletion_once_and_both_notices_with_all() {
    let home = Home::enrolled(&[DELETED_KEY]);
    let page = sample("computer-inbox-opt-in");
    let mut metadata: Value = serde_json::from_str(&page.reply.body).unwrap();
    // The page was recorded in another account than the one of this test computer.
    for notice in metadata["notices"].as_array_mut().unwrap() {
        if notice["deletion"].is_object() {
            notice["deletion"]["account"] = json!(support::ACCOUNT);
        }
    }
    let cursor = metadata["cursor"].as_str().unwrap();
    for all in [false, true] {
        let mut steps = exchange_steps();
        steps.extend([
            Step::new(
                "GET",
                "/v1/machine/approvals",
                json!({"enrollments":[], "cursor":null}),
            ),
            Step::new(
                "GET",
                "/v1/machine/removals",
                json!({"removals":[], "cursor":null}),
            ),
            page.step()
                .raw_reply(metadata.to_string())
                .expect(|r| assert_eq!(r.bearer(), Some(WORKER))),
            Step::new(
                "GET",
                format!("{}&cursor={cursor}", page.request.path),
                json!({"notices":[], "cursor":cursor}),
            ),
            Step::new(
                "GET",
                "/v1/machine/merges",
                json!({"merges":[], "cursor":null}),
            ),
            Step::new("GET", "/v1/machine/keys?linked=1", json!({"keys":[]})),
        ]);
        let server = StandIn::new(steps);
        let out = home.run(
            &server,
            if all {
                &["devices", "list", "--all"]
            } else {
                &["devices", "list"]
            },
            false,
            "",
        );
        assert_exit(&out, 0);
        assert!(!text(&out).contains("deletion is pending"));
        assert_eq!(
            text(&out)
                .matches("was cancelled. Nothing is pending.")
                .count(),
            1
        );
        // Beside its cancellation, the request must not alarm anybody.
        assert_eq!(
            text(&out).matches("has been cancelled since.").count(),
            usize::from(all)
        );
        assert_eq!(server.requests().len(), 8);
        server.finish();
    }
}

#[test]
fn approval_off_inbox_shows_deletion_notices_with_opt_in_and_no_receipt() {
    let home = Home::enrolled(&[DELETED_KEY]);
    for all in [false, true] {
        let mut steps = exchange_steps();
        // With no device approvals in force, the roster has no approval requests; the
        // inbox still carries pending and cancelled deletion notices on the next pages.
        let notice = |id, seq, state, reason, version| {
            json!({
                "notice_id":id, "server_seq":seq, "kind":"account-deletion-v1", "operation_id":DELETION_ID,
                "state_version":version, "deletion":view(state, reason, (state == "pending").then_some("coverage_incomplete"))
            })
        };
        // A second request after the cancellation is still pending and has to say so.
        let mut requested_again = notice("01ARZ3NDEKTSV4RRFFQ69G5FAE", "3", "pending", None, "1");
        requested_again["operation_id"] = json!(SECOND_DELETION_ID);
        requested_again["deletion"]["deletion_id"] = json!(SECOND_DELETION_ID);
        steps.extend([
        Step::new(
            "GET",
            "/v1/machine/approvals",
            json!({"enrollments":[], "cursor":null}),
        ),
        Step::new(
            "GET",
            "/v1/machine/removals",
            json!({"removals":[], "cursor":null}),
        ),
        Step::new(
            "GET",
            "/v1/machine/notices?accept=account-deletion-v1",
            json!({"notices":[notice(NOTICE_ID, "1", "pending", None, "1")], "cursor":"page-1"}),
        ),
        Step::new(
            "GET",
            "/v1/machine/notices?accept=account-deletion-v1&cursor=page-1",
            json!({"notices":[
            notice("01ARZ3NDEKTSV4RRFFQ69G5FAC", "2", "cancelled", Some("org_admin_required"), "2"),
            {"notice_id":"01ARZ3NDEKTSV4RRFFQ69G5FAD", "kind":"future-notice", "future":null},
            requested_again
        ], "cursor":"page-2"}),
        ),
        Step::new(
            "GET",
            "/v1/machine/notices?accept=account-deletion-v1&cursor=page-2",
            json!({"notices":[], "cursor":"page-2"}),
        ),
        Step::new(
            "GET",
            "/v1/machine/merges",
            json!({"merges":[], "cursor":null}),
        ),
        Step::new("GET", "/v1/machine/keys?linked=1", json!({"keys":[]})),
    ]);
        let server = StandIn::new(steps);
        let args: &[&str] = if all {
            &["devices", "list", "--all"]
        } else {
            &["devices", "list"]
        };
        let out = home.run(&server, args, false, "");
        assert_exit(&out, 0);
        assert_eq!(
            text(&out)
                .matches("Account deletion is pending (not before ")
                .count(),
            1
        );
        assert_line(&out, "ck account delete --cancel");
        // The older cancellation says nothing about the request that waits now.
        assert!(
            !text(&out).contains("Nothing is pending."),
            "{}",
            text(&out)
        );
        // Without --all, the first request and its cancellation are one line, which tells the end.
        assert_eq!(text(&out).contains("has been cancelled since."), all);
        assert_line(&out, "time moves once the last hold clears");
        assert_line(&out, "cancelled because you are the only admin");
        if !all {
            assert_line(
                &out,
                "1 notice can't be read by this version. Update CortexKit to read it.",
            );
        }
        assert_eq!(server.requests().len(), 9);
        server.finish();
    }
}

fn deleted_challenge() -> Step {
    sample("machine-token-challenge-account-deleted").step()
}

#[test]
fn forget_refuses_a_live_account_without_removing_anything() {
    let home = Home::enrolled(&[DELETED_KEY]);
    let state = home.account_dir().join("machine.json");
    let before = fs::read(&state).unwrap();
    let server = StandIn::new(exchange_steps());
    let out = home.run(&server, &["forget"], true, "forget\n");
    assert!(
        state.exists(),
        "forget removed machine.json for a live account"
    );
    assert_eq!(fs::read(state).unwrap(), before);
    assert_eq!(home.keys(), json!([DELETED_KEY]));
    assert_exit(&out, 7);
    assert_line(&out, "ck account devices remove <this-computer-key-id>");
    server.finish();
}

#[test]
fn forget_removes_only_fixed_files_and_proven_deleted_key_after_confirmation() {
    let home = Home::enrolled(&[DELETED_KEY, OLDER_KEY, LOOKALIKE, OTHER_KEY]);
    let state = home.account_dir();
    for name in [
        "account.jwt",
        "enrollment.json",
        "pair-registration.json",
        "connected-devices-request.json",
        "relay.json",
        "computer-name.json",
        "keep-me",
    ] {
        write_secret_atomic(&state.join(name), b"test local data").unwrap();
    }
    let server = StandIn::new(vec![]);
    let out = home.run(&server, &["forget"], false, "forget\n");
    assert_exit(&out, 1);
    assert_line(&out, "requires a terminal");
    server.finish();

    let server = StandIn::new(vec![deleted_challenge()]);
    let out = home.run(&server, &["forget"], true, "no\n");
    assert_exit(&out, 1);
    assert_line(&out, "not confirmed");
    assert_eq!(
        home.keys(),
        json!([DELETED_KEY, OLDER_KEY, LOOKALIKE, OTHER_KEY])
    );
    assert!(state.join("machine.json").exists());
    assert!(state.join("computer-name.json").exists());
    server.finish();

    let mut steps = exchange_steps();
    steps.pop();
    steps.push(sample("machine-token-account-deleted").step());
    let server = StandIn::new(steps);
    let out = home.run(&server, &["forget"], true, "forget\n");
    assert_exit(&out, 0);
    assert_line(&out, &format!("this vault record: {DELETED_KEY}"));
    assert_line(&out, &format!("ck auth remove --id {OLDER_KEY}"));
    assert!(!text(&out).contains(LOOKALIKE));
    assert_eq!(home.keys(), json!([OLDER_KEY, LOOKALIKE, OTHER_KEY]));
    for name in [
        "machine.json",
        "account.jwt",
        "enrollment.json",
        "pair-registration.json",
        "connected-devices-request.json",
        "relay.json",
        "computer-name.json",
    ] {
        assert!(!state.join(name).exists(), "{name} was not removed");
    }
    assert_eq!(
        fs::read(state.join("keep-me")).unwrap(),
        b"test local data\n"
    );
    server.finish();
}

/// The vault was moved away or is another one, and the account is deleted. `login` sends the
/// person to `forget`, so `forget` must not send them back to `login`.
#[test]
fn forget_clears_a_deleted_account_whose_key_went_with_the_vault() {
    for (keys, seed) in [
        (json!([OLDER_KEY]), None),
        (json!([DELETED_KEY]), Some("43")),
    ] {
        let home = Home::enrolled(&[]);
        fs::write(home.root.path().join("key-present"), keys.to_string()).unwrap();
        let config = home.root.path().join("native-vault.json");
        let mut vault: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        vault["only_its_keys"] = json!(true);
        if let Some(seed) = seed {
            vault["seeds"][DELETED_KEY] = json!(seed.repeat(32));
        }
        fs::write(&config, vault.to_string()).unwrap();

        let server = StandIn::new(vec![deleted_challenge()]);
        let out = home.run(&server, &["forget"], true, "forget\n");
        assert_exit(&out, 0);
        assert_line(&out, "no vault record is removed");
        assert_line(
            &out,
            &format!("ck auth remove --id {}", keys[0].as_str().unwrap()),
        );
        assert!(!home.account_dir().join("machine.json").exists());
        assert_eq!(home.keys(), keys);
        server.finish();
    }
}

/// A computer that only waited to join proves the deletion with its request, which needs no key.
/// Without that proof, only a new sign-in helps.
#[test]
fn forget_clears_a_request_whose_key_went_with_the_vault_only_for_a_deleted_account() {
    for (code, exit, line) in [
        ("account_deleted", 0, "no vault record is removed"),
        ("account_not_active", 1, "run `ck account login --pair`"),
    ] {
        let home = Home::enrolled(&[]);
        let config = home.root.path().join("native-vault.json");
        let mut vault: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
        vault["only_its_keys"] = json!(true);
        fs::write(&config, vault.to_string()).unwrap();
        let state = home.account_dir().join("machine.json");
        let enrollment = home.account_dir().join("enrollment.json");
        let mut machine = support::machine();
        machine.vault_key_id = Some(DELETED_KEY.into());
        machine.key_id = None;
        machine.save(&state).unwrap();

        let route = format!("/v1/machine/enrollments/{NOTICE_ID}");
        let read = Step::new("GET", route, Value::Null).refusal(403, code);
        let server = StandIn::new(vec![read]);
        let request = saved_request(&server.base, support::ACCOUNT, false);
        enrollment_state::save(&enrollment, &request).unwrap();
        let out = home.run(&server, &["forget"], true, "forget\n");
        assert_exit(&out, exit);
        assert_line(&out, line);
        assert_eq!(state.exists(), exit != 0);
        assert_eq!(enrollment.exists(), exit != 0);
        server.finish();
    }
}

#[test]
fn forget_that_cannot_remove_a_file_can_be_run_again() {
    let home = Home::enrolled(&[DELETED_KEY, OLDER_KEY]);
    let state = home.account_dir();
    let name = state.join("computer-name.json");
    fs::create_dir(&name).unwrap();
    let server = StandIn::new(vec![deleted_challenge(), deleted_challenge()]);
    let out = home.run(&server, &["forget"], true, "forget\n");
    assert_exit(&out, 1);
    assert_line(&out, "computer-name.json");
    assert_line(
        &out,
        "Remove it yourself, then run `ck account forget` again.",
    );
    assert!(state.join("machine.json").exists());
    assert_eq!(home.keys(), json!([DELETED_KEY, OLDER_KEY]));

    fs::remove_dir(&name).unwrap();
    let out = home.run(&server, &["forget"], true, "forget\n");
    assert_exit(&out, 0);
    assert!(!state.join("machine.json").exists());
    assert_eq!(home.keys(), json!([OLDER_KEY]));
    server.finish();
}

/// The last two files are the proof of the deletion. If one of them can't be removed, the
/// message must not send the person to a second `forget`, which could prove nothing.
#[test]
fn forget_that_cannot_remove_its_proof_names_the_steps_that_are_left() {
    let home = Home::enrolled(&[DELETED_KEY, OLDER_KEY]);
    let state = home.account_dir();
    fs::create_dir(state.join("enrollment.json")).unwrap();
    let server = StandIn::new(vec![deleted_challenge()]);
    let out = home.run(&server, &["forget"], true, "forget\n");
    assert_exit(&out, 1);
    assert_line(
        &out,
        "Delete enrollment.json and machine.json in that folder yourself.",
    );
    assert_line(&out, &format!("ck auth remove --id {DELETED_KEY}"));
    assert!(!text(&out).contains("ck account forget"), "{}", text(&out));
    assert_eq!(home.keys(), json!([DELETED_KEY, OLDER_KEY]));
    server.finish();
}

/// Another program can be finishing this computer's request at the same moment.
#[test]
fn forget_beside_another_login_asks_and_changes_nothing() {
    let home = Home::enrolled(&[DELETED_KEY]);
    let state = home.account_dir().join("machine.json");
    let before = fs::read(&state).unwrap();
    let _other = cortexkit_account_cli::enrollment_state::TransitionLock::acquire(
        &home.account_dir().join("enrollment.json"),
    )
    .unwrap();
    let server = StandIn::new(vec![]);
    let out = home.run(&server, &["forget"], true, "forget\n");
    assert_exit(&out, 1);
    assert_line(
        &out,
        "Another command is still working on this computer's sign-in, so this one changed nothing.",
    );
    assert_eq!(fs::read(&state).unwrap(), before);
    assert_eq!(home.keys(), json!([DELETED_KEY]));
    server.finish();
}

const ENROLLMENT_TOKEN: &str = "fixture-enrollment-token";

/// The request `NOTICE_ID` of this test computer's key to join `account`, alone or as a pair.
fn saved_request(origin: &str, account: &str, pair: bool) -> Pending {
    let device = |seed: u8| ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
    let hex = cortexkit_account_cli::machine::hex;
    let pair = pair.then(|| PairPending {
        x25519_pubkey_hex: hex(device(9).to_montgomery().as_bytes()),
        ed25519_pubkey_hex: hex(device(8).as_bytes()),
        handoff: None,
        vault_collected: false,
        collect_sent: false,
        collected_key_id: None,
        registration_id: None,
    });
    Pending {
        service_origin: Some(origin.into()),
        loaded: None,
        write_id: None,
        account: account.into(),
        device_id: NOTICE_ID.into(),
        target_machine_key_id: None,
        ed25519_pubkey_hex: support::PUBLIC.into(),
        approval_fingerprint: match &pair {
            None => MachineApprovalFingerprint::from_ed25519_hex(support::PUBLIC)
                .unwrap()
                .to_hex(),
            Some(pair) => PairApprovalFingerprint::from_public_keys_hex(
                support::PUBLIC,
                &pair.x25519_pubkey_hex,
                &pair.ed25519_pubkey_hex,
            )
            .unwrap()
            .to_hex(),
        },
        enrollment_token: ENROLLMENT_TOKEN.to_owned().into(),
        token_expires_at_ms: None,
        pair,
    }
}

/// Such a computer has no key that could prove the deletion. The service says it to the token of
/// the request, also to one that has expired, on each route of the request.
#[test]
fn a_computer_that_never_got_a_key_learns_that_the_account_is_deleted_and_can_forget_it() {
    for (pair, expired) in [(false, false), (false, true), (true, false), (true, true)] {
        let home = Home::enrolled(&[DELETED_KEY]);
        let state = home.account_dir().join("machine.json");
        let enrollment = home.account_dir().join("enrollment.json");
        let mut machine = support::machine();
        machine.vault_key_id = Some(DELETED_KEY.into());
        machine.key_id = None;
        machine.save(&state).unwrap();
        let route = format!("/v1/machine/enrollments/{NOTICE_ID}");
        let deleted = |step: Step| {
            step.refusal(403, "account_deleted")
                .expect(|request| assert_eq!(request.bearer(), Some(ENROLLMENT_TOKEN)))
        };
        let read = || deleted(Step::new("GET", &route, Value::Null));
        // An expired token is renewed before it is used, except where nothing may be changed.
        let read_or_renew = || {
            if expired {
                let path = format!("{route}/proof/challenge");
                deleted(Step::new("POST", path, Value::Null))
            } else {
                read()
            }
        };
        let list = if pair { read() } else { read_or_renew() };
        let server = StandIn::new(vec![read(), read_or_renew(), list]);
        let mut request = saved_request(&server.base, support::ACCOUNT, pair);
        request.token_expires_at_ms = expired.then_some(1);
        enrollment_state::save(&enrollment, &request).unwrap();

        let out = home.run(&server, &["status", "--json"], false, "");
        assert_exit(&out, 5);
        assert_line(
            &out,
            "The account that this computer asked to join was deleted, so its request is over",
        );
        assert!(state.exists() && enrollment.exists());
        let out = home.run(&server, &["forget"], true, "forget\n");
        assert_exit(&out, 0);
        assert!(!state.exists() && !enrollment.exists());
        assert_eq!(home.keys(), json!([]));
        // No Connected Devices answers here, so its half of a pair can be left.
        assert_eq!(
            text(&out).contains("end that with `ck callosum join cancel`"),
            pair,
            "{}",
            text(&out)
        );

        // The list drops such a request itself. A pair is left to `login` and `forget`, because
        // Connected Devices has a half of it.
        machine.save(&state).unwrap();
        enrollment_state::save(&enrollment, &request).unwrap();
        let out = home.run(&server, &["devices", "list"], false, "");
        assert_exit(&out, if pair { 5 } else { 1 });
        assert_line(
            &out,
            if pair {
                "This account no longer exists. Run `ck account forget`"
            } else {
                "The account that this computer asked to join was deleted, so its request is over"
            },
        );
        assert!(!text(&out).contains("was cancelled"), "{}", text(&out));
        assert_eq!(enrollment.exists(), pair);
        server.finish();
    }
}

/// A saved request can be from another account than the deleted one. Nobody else could finish
/// or withdraw it. A saved account token can be of another account, too.
#[test]
fn forget_keeps_the_saved_requests_of_another_account() {
    for own in [true, false] {
        let home = Home::enrolled(&[DELETED_KEY]);
        let mut steps = vec![deleted_challenge()];
        if !own {
            steps.push(
                Step::new("POST", "/v1/machine/enroll/start", Value::Null)
                    .refusal(503, "authentication_unavailable"),
            );
        }
        let server = StandIn::new(steps);
        let account = if own { support::ACCOUNT } else { EMAIL_ACCOUNT };
        let enrollment = home.account_dir().join("enrollment.json");
        let registration = home.account_dir().join("pair-registration.json");
        enrollment_state::save(&enrollment, &saved_request(&server.base, account, false)).unwrap();
        enrollment_state::save_registration(
            &registration,
            PairRegistration {
                write_id: String::new(),
                saved_at_ms: 1,
                rendezvous_origin: server.base.clone(),
                service_origin: server.base.clone(),
                account: account.into(),
                challenge_id: NOTICE_ID.into(),
                machine_ed25519_pubkey_hex: support::PUBLIC.into(),
                x25519_pubkey_hex: "00".repeat(32),
                ed25519_pubkey_hex: "00".repeat(32),
                body: "fixture-registration-body".to_owned().into(),
            },
        )
        .unwrap();
        let token = home.account_dir().join("account.jwt");
        let claims = URL_SAFE_NO_PAD.encode(json!({"account_id": account}).to_string());
        write_secret_atomic(&token, format!("header.{claims}.signature").as_bytes()).unwrap();
        let out = home.run(&server, &["forget"], true, "forget\n");
        assert_exit(&out, 0);
        assert!(!home.account_dir().join("machine.json").exists());
        assert_eq!(home.keys(), json!([]));
        if !own {
            // A later sign-in to another account doesn't need them, and doesn't clear them either.
            let read = || [&enrollment, &registration].map(|file| fs::read(file).unwrap());
            let saved = read();
            let login = ["login", "--method", "github", "--account", support::ACCOUNT];
            let next = home.run(&server, &login, false, "");
            assert_exit(&next, 1);
            assert_line(&next, "[authentication_unavailable]");
            assert_eq!(read(), saved);
        }
        for file in [enrollment, registration, token] {
            assert_eq!(file.exists(), !own, "{}", file.display());
            let name = file.file_name().unwrap().to_str().unwrap();
            let kept = format!("{name}, because it belongs to another account or key.");
            assert_eq!(text(&out).contains(&kept), !own, "{}", text(&out));
        }
        server.finish();
    }
}

/// A computer without a key ID proves the deletion only with a request that it still has.
#[test]
fn forget_clears_an_enrollment_whose_reply_was_lost() {
    for lost_reply in [true, false] {
        let home = Home::enrolled(&[DELETED_KEY]);
        let state = home.account_dir().join("machine.json");
        let mut machine = cortexkit_account_cli::machine::Machine::load(&state).unwrap();
        machine.key_id = None;
        machine.enrollment_jti = lost_reply.then(|| NOTICE_ID.into());
        machine.save(&state).unwrap();
        let server = StandIn::new(if lost_reply {
            vec![
                Step::new("POST", "/v1/machine/keys/recover/challenge", Value::Null)
                    .refusal(403, "account_deleted"),
            ]
        } else {
            vec![]
        });
        let out = home.run(&server, &["forget"], true, "forget\n");
        assert_exit(&out, if lost_reply { 0 } else { 7 });
        assert_eq!(state.exists(), !lost_reply);
        server.finish();
    }
}

fn enrollment_ceremony() -> (Vec<Step>, String) {
    let vectors: Value =
        serde_json::from_str(include_str!("fixtures/machine-key/vectors.json")).unwrap();
    let lookup = |name| {
        vectors["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == name)
            .unwrap()
    };
    let body = |row: &Value, direction: &str| {
        serde_json::from_str::<Value>(row[direction]["body"].as_str().unwrap()).unwrap()
    };
    let code = body(lookup("enrollment:complete"), "request")["completion_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let steps = [
        "enrollment:start",
        "enrollment:challenge",
        "enrollment:complete",
        "enroll:accepted",
    ]
    .into_iter()
    .map(|name| {
        let row = lookup(name);
        let mut expected = body(row, "request");
        if name == "enrollment:start" {
            expected["platform"] = json!(std::env::consts::OS);
        }
        let reply = body(row, "reply");
        let step = Step::new(
            "POST",
            row["request"]["path"].as_str().unwrap(),
            reply.clone(),
        )
        .expect(move |r| {
            assert!(
                r.body() == &expected,
                "machine enrollment request did not match the recorded shape"
            );
        });
        if name == "enrollment:start" {
            step.reply_with(move |request| {
                let mut reply = reply.clone();
                let loopback = format!("http://{}", request.header("host").unwrap());
                reply["approval_url"] = json!(reply["approval_url"].as_str().unwrap().replacen(
                    "https://account.cortexkit.io",
                    &loopback,
                    1
                ));
                reply
            })
        } else {
            step
        }
    })
    .collect();
    (steps, code)
}

/// The key was in the deleted account, or its request got no answer. Either way the service says
/// that the account is deleted, and the same run signs in with a key that it doesn't know yet.
#[test]
fn a_login_clears_a_deleted_account_and_enrolls_with_a_new_key() {
    const NEXT_KEY: &str = "signing:ck-account-machine:3";
    for lost_reply in [false, true] {
        let home = Home::enrolled(&[DELETED_KEY]);
        let path = home.account_dir().join("machine.json");
        let mut old = cortexkit_account_cli::machine::Machine::load(&path).unwrap();
        old.account = NOTICE_ID.into();
        if lost_reply {
            old.key_id = None;
            old.enrollment_jti = Some(DELETION_ID.into());
        }
        old.save(&path).unwrap();
        let relay = home.account_dir().join("relay.json");
        write_secret_atomic(&relay, b"{}").unwrap();
        let name = home.account_dir().join("computer-name.json");
        write_secret_atomic(&name, br#"{"name":"Vector workstation"}"#).unwrap();

        let (ceremony, code) = enrollment_ceremony();
        let mut steps = vec![if lost_reply {
            Step::new("POST", "/v1/machine/keys/recover/challenge", Value::Null)
                .refusal(403, "account_deleted")
        } else {
            deleted_challenge()
        }];
        steps.extend(ceremony);
        let server = StandIn::new(steps);
        let out = home.run(
            &server,
            &["login", "--paste", "--account", "Vector-Owner"],
            false,
            &format!("{code}\n"),
        );
        assert_exit(&out, 0);
        let first = if lost_reply {
            "The account that this computer asked to join was deleted"
        } else {
            "The account that this computer was in was deleted"
        };
        assert!(text(&out).starts_with(first), "{}", text(&out));
        assert_line(&out, "Machine enrolled for account");
        let machine = cortexkit_account_cli::machine::Machine::load(&path).unwrap();
        assert_ne!(machine.account, old.account);
        assert_eq!(machine.vault_key_id.as_deref(), Some(NEXT_KEY));
        assert_eq!(home.keys(), json!([NEXT_KEY]));
        assert!(!relay.exists());
        // A name that somebody gave this computer stays its name.
        assert!(name.exists());
        server.finish();
    }
}

#[test]
fn after_forget_a_login_enrolls_like_a_new_computer() {
    let home = Home::enrolled(&[DELETED_KEY]);
    let path = home.account_dir().join("machine.json");
    let server = StandIn::new(vec![deleted_challenge()]);
    let out = home.run(&server, &["forget"], true, "forget\n");
    assert_exit(&out, 0);
    assert!(!path.exists());
    server.finish();

    let (steps, code) = enrollment_ceremony();
    let server = StandIn::new(steps);
    let out = home.run(
        &server,
        &["login", "--paste", "--account", "Vector-Owner"],
        false,
        &format!("{code}\n"),
    );
    assert_exit(&out, 0);
    assert_line(&out, "Machine enrolled for account");
    let machine = cortexkit_account_cli::machine::Machine::load(&path).unwrap();
    assert_eq!(machine.vault_key_id.as_deref(), Some(OLDER_KEY));
    server.finish();
}

#[test]
fn machine_registration_refusals_do_not_retry_or_rotate_the_key() {
    for (http, error, code, fragment) in [
        // Nothing of that account is saved here, so `forget` would refuse.
        (
            403,
            "account_deleted",
            5,
            "To join another account, run `ck account login`.",
        ),
        (
            409,
            "account_deletion_pending",
            6,
            "ck account delete --cancel",
        ),
    ] {
        let home = Home::new();
        let (mut steps, input) = enrollment_ceremony();
        let refused = steps.pop().unwrap().refusal(http, error);
        steps.push(refused);
        let server = StandIn::new(steps);
        let out = home.run(
            &server,
            &["login", "--paste", "--account", "Vector-Owner"],
            false,
            &format!("{input}\n"),
        );
        assert_exit(&out, code);
        assert_line(&out, fragment);
        assert_eq!(server.requests().len(), 4);
        assert_eq!(home.keys(), json!([OLDER_KEY]));
        server.finish();
    }
}

#[test]
fn deletion_view_requires_every_member_and_canonical_scalars() {
    let valid = view("pending", None, None);
    assert!(serde_json::from_value::<DeletionView>(valid.clone()).is_ok());
    for name in valid.as_object().unwrap().keys() {
        let mut incomplete = valid.clone();
        incomplete.as_object_mut().unwrap().remove(name);
        assert!(
            serde_json::from_value::<DeletionView>(incomplete).is_err(),
            "accepted missing {name}"
        );
    }
    for (name, value) in [
        ("extra", Value::Null),
        ("execute_after_ms", json!(123)),
        ("created_at_ms", json!("001")),
        ("state_version", json!("0")),
        ("account", json!(support::ACCOUNT.to_lowercase())),
        ("requested_method", json!("legacy_unknown")),
        ("automatic_hold", json!("capacity_unavailable")),
    ] {
        let mut malformed = valid.clone();
        malformed[name] = value;
        assert!(
            serde_json::from_value::<DeletionView>(malformed).is_err(),
            "accepted invalid {name}"
        );
    }
}
