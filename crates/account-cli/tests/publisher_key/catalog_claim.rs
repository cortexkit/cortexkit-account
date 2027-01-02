use super::support::deletion_vectors::catalog as deletion_sample;
use super::{
    key_post, key_reply_for_vault, key_sign_in, listed_scope, recorded_reply, refused,
    single_key_sign_in, success_for, success_reply, StandIn, Step, Value, Vault, ATTESTATION,
    PUBLIC,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const CLAIMS: &[u8] = include_bytes!("../fixtures/catalog-claims-v1/claims.json");
const LOGINS: &[u8] = include_bytes!(
    "../fixtures/account-login-catalog-claim-v1/catalog-claim-and-first-key-replies.json"
);
const RECOVERY_LOGINS: &[u8] = include_bytes!(
    "../fixtures/account-login-catalog-claim-v1/catalog-claim-and-recover-key-replies.json"
);
const RECOVERY_KEYS: &[u8] =
    include_bytes!("../fixtures/catalog-keys-recover-v1/keys-recover.json");
pub(super) const PERSONAL: &str = "claimv-personal";
const ORGANIZATION: &str = "claimv-org";
const ORG: &str = "01JGFJJZ00C1A1000000000003";
pub(super) const FOLLOWUP: &str = "<first_key_attestation>";
pub(super) const RECOVERY_FOLLOWUP: &str = "<recover_key_attestation>";
const CLAIM: &str = "<claim_attestation>";
const BEARER: &str = "<account_jwt>";

#[test]
fn claim_login_and_recovery_fixtures_match_recorded_bytes() {
    for (bytes, len, sha256) in [
        (
            CLAIMS,
            35_101,
            "59c6be8010678137dea214603642e6ed1cef0c7bb830ff60671b064e10c5b5bb",
        ),
        (
            LOGINS,
            2_503,
            "4dce21391fe0458c05e48ccdb4c957d376ac733fe411fd3ed0159662d0eb5183",
        ),
        (
            RECOVERY_LOGINS,
            2_519,
            "c6614623ebd9bf3f7f967b104478eca351f74c9a32da88da52768466fecd2cc1",
        ),
        (
            RECOVERY_KEYS,
            17_635,
            "1c0d6c3e4ae8cb48d1f8a934c1885f3eece746b1e0aa3aa98b2b08903cc81cc6",
        ),
    ] {
        assert_eq!(bytes.len(), len);
        assert_eq!(format!("{:x}", Sha256::digest(bytes)), sha256);
    }
}

fn claim_sample(name: &str) -> &'static Value {
    static OBS: OnceLock<Value> = OnceLock::new();
    let vectors = OBS.get_or_init(|| serde_json::from_slice(CLAIMS).unwrap());
    named(&vectors["cases"], name)
}

fn recovery_sample(name: &str) -> &'static Value {
    static OBS: OnceLock<Value> = OnceLock::new();
    named(
        &OBS.get_or_init(|| serde_json::from_slice(RECOVERY_KEYS).unwrap())["cases"],
        name,
    )
}

fn named<'a>(cases: &'a Value, name: &str) -> &'a Value {
    cases
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("missing observation {name}"))
}

fn body(value: &Value) -> &str {
    value["body"].as_str().unwrap()
}

fn json_response(step: Step, case: &str) -> Step {
    let reply = &claim_sample(case)["reply"];
    assert_eq!(reply["content_type"], "application/json");
    step.status(reply["status"].as_u64().unwrap().try_into().unwrap())
        .raw_reply(body(reply))
}

fn claim_start_name(org: Option<&str>) -> &'static str {
    if org.is_some() {
        "org-start"
    } else {
        "personal-start"
    }
}

pub(super) fn combined_sign_in(
    scope: &'static str,
    org: Option<&'static str>,
    recorded_claim_tokens: bool,
) -> Vec<Step> {
    static OBS: OnceLock<Value> = OnceLock::new();
    combined_sign_in_for(
        scope,
        org,
        recorded_claim_tokens,
        "first-key",
        OBS.get_or_init(|| serde_json::from_slice(LOGINS).unwrap()),
    )
}

pub(super) fn recovery_sign_in(scope: &'static str, org: Option<&'static str>) -> Vec<Step> {
    static OBS: OnceLock<Value> = OnceLock::new();
    combined_sign_in_for(
        scope,
        org,
        false,
        "recover-key",
        OBS.get_or_init(|| serde_json::from_slice(RECOVERY_LOGINS).unwrap()),
    )
}

fn combined_sign_in_for(
    scope: &'static str,
    org: Option<&'static str>,
    recorded_claim_tokens: bool,
    followup: &str,
    observations: &Value,
) -> Vec<Step> {
    let prefix = if org.is_some() { "org" } else { "personal" };
    let start = named(
        observations,
        &format!("{prefix}-claim-and-{followup}-start"),
    );
    let complete = named(
        observations,
        &format!("{prefix}-claim-and-{followup}-complete"),
    );
    let mut expected_binding: Value = serde_json::from_str(body(&start["request"])).unwrap();
    // Keep the recorded actions while replaying against the same target and
    // signing key on both stand-ins.
    for binding in ["catalog_binding", "catalog_followup_binding"] {
        expected_binding[binding]["scope"] = json!(scope);
        if let Some(org) = org {
            expected_binding[binding]["org"] = json!(org);
        }
    }
    expected_binding["catalog_followup_binding"]["public_key"] = json!(PUBLIC);
    let (start_body, complete_body) = if recorded_claim_tokens {
        let request = &claim_sample(claim_start_name(org))["request"];
        let claim: Value = serde_json::from_str(body(request)).unwrap();
        let bearer = request["headers"]["Authorization"]
            .as_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        // Fill account response placeholders with the synthetic credentials the
        // recorded catalog request expects. The account sample already uses our vault key.
        (
            body(start).to_string(),
            body(complete)
                .replace(CLAIM, claim["attestation"].as_str().unwrap())
                .replace(BEARER, bearer),
        )
    } else {
        // Keep the recorded reply shape but shorten the account-side poll wait.
        (
            body(start).replace("\"interval\":5", "\"interval\":1"),
            body(complete).to_string(),
        )
    };
    let expected_poll: Value = serde_json::from_str(body(&complete["request"])).unwrap();
    vec![
        Step::new("POST", "/v1/login/start", Value::Null)
            .header("Cache-Control", "no-store")
            .raw_reply(start_body.replace("<user_code>", "ABCD-EFGH"))
            .expect(move |req| assert_eq!(req.body(), &expected_binding)),
        Step::new("POST", "/v1/login/poll", Value::Null)
            .header("Cache-Control", "no-store")
            .raw_reply(complete_body)
            .expect(move |req| assert_eq!(req.body(), &expected_poll)),
    ]
}

pub(super) fn unclaimed(scope: &str) -> Step {
    recorded_reply(
        listed_scope(format!("/v1/scopes/{scope}"), json!([])),
        "scope-unknown",
    )
}

pub(super) fn claim_start(scope: &str, org: Option<&str>, case: &str, exact_request: bool) -> Step {
    json_response(
        claim_start_request(scope, org, exact_request.then_some(case)),
        case,
    )
}

pub(super) fn claim_start_request(
    scope: &str,
    org: Option<&str>,
    exact_case: Option<&str>,
) -> Step {
    let route = if org.is_some() {
        "github"
    } else {
        "github-user"
    };
    let path = format!("/v1/scopes/{scope}/claim/{route}");
    let (wire_body, bearer) = if let Some(case) = exact_case {
        let request = &claim_sample(case)["request"];
        assert_eq!(path, request["path"]);
        (
            body(request).to_string(),
            request["headers"]["Authorization"]
                .as_str()
                .unwrap()
                .to_string(),
        )
    } else {
        // Some failures were recorded using malformed requests. Replay their exact
        // replies against a valid CLI request rather than teaching the CLI to send those.
        let org_member = org.map_or_else(String::new, |org| format!("\"org\":\"{org}\","));
        (
            format!(r#"{{{org_member}"attestation":"{CLAIM}"}}"#),
            format!("Bearer {BEARER}"),
        )
    };
    Step::new("POST", path, Value::Null).expect(move |req| {
        assert_eq!(req.header("content-type"), Some("application/json"));
        assert!(
            req.header("authorization") == Some(&bearer),
            "claim did not carry its account bearer"
        );
        assert!(
            req.raw_body == wire_body,
            "claim did not carry its exact org and claim attestation"
        );
    })
}

pub(super) fn poll(start_case: &str, reply_case: &str) -> Step {
    let start: Value = serde_json::from_str(body(&claim_sample(start_case)["reply"])).unwrap();
    json_response(
        poll_request(format!(
            "/v1/claims/{}",
            start["attempt_id"].as_str().unwrap()
        )),
        reply_case,
    )
}

fn poll_request(path: impl Into<String>) -> Step {
    Step::new("GET", path, Value::Null).expect(|req| {
        assert!(req.header("authorization").is_none());
        assert!(req.body.is_none());
    })
}

fn args(scope: &'static str, org: Option<&'static str>) -> Vec<&'static str> {
    let mut args = vec!["--scope", scope];
    if let Some(org) = org {
        args.extend(["--org", org]);
    }
    args
}

pub(super) fn first_path(scope: &str) -> String {
    format!("/v1/scopes/{scope}/keys/first")
}

#[test]
fn claims_unclaimed_scope_then_registers_with_followup_in_one_sign_in() {
    let vault = Vault::for_scope(PERSONAL, false);
    let account = StandIn::new(combined_sign_in(PERSONAL, None, true));
    let catalog = StandIn::new(vec![
        unclaimed(PERSONAL),
        claim_start(PERSONAL, None, "personal-start", true),
        poll("personal-start", "personal-poll-pending"),
        poll("personal-start", "personal-poll-claimed"),
        key_post(
            first_path(PERSONAL),
            None,
            FOLLOWUP,
            success_reply("first-key-personal"),
        )
        .status(201),
    ]);
    let output = vault.run(&account, &catalog, &args(PERSONAL, None), None);
    let stdout = success_for(output, PERSONAL, &vault.key_id);
    assert!(stdout.contains("Open this URL manually: https://github.com/login/oauth/authorize?"));
    vault.assert_calls(true);
    assert_eq!(account.requests().len(), 2);
    assert_eq!(catalog.requests().len(), 5);
    account.finish();
    catalog.finish();
}

#[test]
fn organization_claim_binds_both_attestations_and_the_claim_request() {
    let vault = Vault::for_scope(ORGANIZATION, true);
    let account = StandIn::new(combined_sign_in(ORGANIZATION, Some(ORG), true));
    let catalog = StandIn::new(vec![
        unclaimed(ORGANIZATION),
        claim_start(ORGANIZATION, Some(ORG), "org-start", true),
        poll("org-start", "org-poll-pending").header("Retry-After", "0"),
        poll("org-start", "org-poll-claimed"),
        key_post(
            first_path(ORGANIZATION),
            Some(ORG),
            FOLLOWUP,
            success_reply("first-key-org"),
        )
        .status(201),
    ]);
    success_for(
        vault.run(&account, &catalog, &args(ORGANIZATION, Some(ORG)), None),
        ORGANIZATION,
        &vault.key_id,
    );
    vault.assert_calls(false);
    account.finish();
    catalog.finish();
}

#[test]
fn expired_followup_gets_one_extra_first_key_sign_in() {
    let vault = Vault::for_scope(PERSONAL, true);
    let mut sign_in = combined_sign_in(PERSONAL, None, false);
    sign_in.extend(single_key_sign_in(PERSONAL, None));
    let account = StandIn::new(sign_in);
    let catalog = StandIn::new(vec![
        unclaimed(PERSONAL),
        claim_start(PERSONAL, None, "personal-start", false),
        poll("personal-start", "personal-poll-claimed"),
        registered_refusal("attestation-invalid-wrong-account"),
        key_post(
            first_path(PERSONAL),
            None,
            ATTESTATION,
            success_reply("first-key-personal"),
        )
        .status(201),
    ]);
    let mut args = args(PERSONAL, None);
    args.extend(["--catalog-claim-test-age-seconds", "300"]);
    let stdout = success_for(
        vault.run(&account, &catalog, &args, None),
        PERSONAL,
        &vault.key_id,
    );
    assert!(stdout.contains("first-key approval expired"));
    assert_eq!(account.requests().len(), 4);
    account.finish();
    catalog.finish();
}

#[test]
fn fresh_invalid_followup_is_not_retried() {
    let vault = Vault::for_scope(PERSONAL, true);
    let account = StandIn::new(combined_sign_in(PERSONAL, None, false));
    let catalog = StandIn::new(vec![
        unclaimed(PERSONAL),
        claim_start(PERSONAL, None, "personal-start", false),
        poll("personal-start", "personal-poll-claimed"),
        registered_refusal("attestation-invalid-wrong-account"),
    ]);
    refused(
        vault.run(&account, &catalog, &args(PERSONAL, None), None),
        "attestation_invalid",
        "Sign in as the scope's owner",
    );
    account.finish();
    catalog.finish();
}

pub(super) fn registered_refusal(case: &str) -> Step {
    recorded_reply(
        key_post(first_path(PERSONAL), None, FOLLOWUP, Value::Null),
        case,
    )
}

pub(super) fn scope_with_other_keys(scope: &str) -> Step {
    let reply = &recovery_sample("scope-after-recover-personal")["reply"];
    let scope_reply: Value = serde_json::from_str(body(reply)).unwrap();
    listed_scope(format!("/v1/scopes/{scope}"), scope_reply["keys"].clone())
}

/// The recorded reply after a recovery lists the former key first and the current one
/// after it. This computer's key takes the place of one of them.
pub(super) fn scope_with_this_key_at(scope: &str, index: usize) -> Step {
    let reply = &recovery_sample("scope-after-recover-personal")["reply"];
    let mut keys = serde_json::from_str::<Value>(body(reply)).unwrap()["keys"].take();
    keys[index]["public_key"] = json!(PUBLIC);
    keys[index]["fingerprint"] =
        json!(cortexkit_account_cli::machine::fingerprint(PUBLIC).unwrap());
    listed_scope(format!("/v1/scopes/{scope}"), keys)
}

#[test]
fn a_key_that_another_computer_replaced_is_not_reported_as_registered() {
    let vault = Vault::for_scope(PERSONAL, true);
    let account = StandIn::new(vec![]);
    let catalog = StandIn::new(vec![
        scope_with_this_key_at(PERSONAL, 0),
        scope_with_this_key_at(PERSONAL, 1),
    ]);

    let output = vault.run(&account, &catalog, &args(PERSONAL, None), None);
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("Fingerprint:"));
    let stderr = String::from_utf8(output.stderr).unwrap();
    for text in [
        "Another computer has replaced this computer's publisher key",
        &format!("`ck auth remove --id {}`", vault.key_id),
        &format!("`ck account publisher-key --scope {PERSONAL}`"),
    ] {
        assert!(stderr.contains(text), "{stderr}");
    }

    let output = vault.run(&account, &catalog, &args(PERSONAL, None), None);
    success_for(output, PERSONAL, &vault.key_id);
    account.finish();
    catalog.finish();
}

pub(super) fn recover_post(
    scope: &str,
    org: Option<&'static str>,
    attestation: &'static str,
    case: &str,
) -> Step {
    let reply = &recovery_sample(case)["reply"];
    assert_eq!(reply["content_type"], "application/json");
    let status = reply["status"].as_u64().unwrap().try_into().unwrap();
    let path = format!("/v1/scopes/{scope}/keys/recover");
    if status == 201 {
        key_post(path, org, attestation, key_reply_for_vault(body(reply))).status(status)
    } else {
        key_post(path, org, attestation, Value::Null)
            .status(status)
            .raw_reply(body(reply))
    }
}

#[test]
fn lost_key_skips_github_claim_on_scope_taken_and_recovers_in_one_sign_in() {
    let org = Some(ORG);
    let vault = Vault::for_scope(ORGANIZATION, false);
    let account = StandIn::new(recovery_sign_in(ORGANIZATION, org));
    let catalog = StandIn::new(vec![
        scope_with_other_keys(ORGANIZATION),
        claim_start(ORGANIZATION, org, "start-scope-taken", false),
        recover_post(ORGANIZATION, org, RECOVERY_FOLLOWUP, "recover-key-org"),
    ]);

    let stdout = success_for(
        vault.run(&account, &catalog, &args(ORGANIZATION, org), None),
        ORGANIZATION,
        &vault.key_id,
    );
    // The person learns what goes on to end before the sign-in, while they can still stop.
    let warned = stdout.find("ends the other one").expect("a warning");
    assert!(
        warned < stdout.find("Open this URL manually").unwrap(),
        "{stdout}"
    );
    assert!(!stdout.contains("Authorize the scope claim with GitHub"));
    assert!(!stdout.contains("--replace"));
    vault.assert_calls(true);
    assert_eq!(account.requests().len(), 2);
    assert_eq!(catalog.requests().len(), 3);
    account.finish();
    catalog.finish();
}

#[test]
fn reclaim_polls_github_then_recovers_with_the_same_sign_in() {
    let vault = Vault::for_scope(PERSONAL, false);
    let account = StandIn::new(recovery_sign_in(PERSONAL, None));
    let start = &deletion_sample("reclaim-start").reply;
    let claimed = deletion_sample("reclaim-poll");
    let poll_request = || poll_request(&claimed.request.path);
    let catalog = StandIn::new(vec![
        scope_with_other_keys(PERSONAL),
        start.apply(claim_start_request(PERSONAL, None, None)),
        json_response(poll_request(), "personal-poll-pending").header("Retry-After", "0"),
        claimed.reply.apply(poll_request()),
        // The recorded deletion sample has no private key for our vault to sign with.
        // Use the stand-in vault's own key here so the CLI also checks the returned key.
        recover_post(PERSONAL, None, RECOVERY_FOLLOWUP, "recover-key-personal"),
    ]);

    let stdout = success_for(
        vault.run(&account, &catalog, &args(PERSONAL, None), None),
        PERSONAL,
        &vault.key_id,
    );
    assert!(stdout.contains("Open this URL manually: https://github.com/login/oauth/authorize?"));
    assert_eq!(account.requests().len(), 2);
    assert_eq!(catalog.requests().len(), 5);
    account.finish();
    catalog.finish();
}

#[test]
fn recovery_refuses_a_name_owned_by_another_account() {
    let vault = Vault::for_scope(PERSONAL, true);
    let account = StandIn::new(recovery_sign_in(PERSONAL, None));
    let catalog = StandIn::new(vec![
        scope_with_other_keys(PERSONAL),
        claim_start(PERSONAL, None, "start-scope-taken", false),
        recover_post(
            PERSONAL,
            None,
            RECOVERY_FOLLOWUP,
            "attestation-invalid-wrong-account",
        ),
    ]);

    refused(
        vault.run(&account, &catalog, &args(PERSONAL, None), None),
        "attestation_invalid",
        "The scope belongs to another account.",
    );
    account.finish();
    catalog.finish();
}

#[test]
fn recovery_with_no_key_falls_back_to_first_key_with_a_new_sign_in() {
    let vault = Vault::for_scope(PERSONAL, true);
    let mut sign_in = recovery_sign_in(PERSONAL, None);
    sign_in.extend(single_key_sign_in(PERSONAL, None));
    let account = StandIn::new(sign_in);
    let catalog = StandIn::new(vec![
        scope_with_other_keys(PERSONAL),
        claim_start(PERSONAL, None, "start-scope-taken", false),
        recover_post(PERSONAL, None, RECOVERY_FOLLOWUP, "action-not-allowed"),
        key_post(
            first_path(PERSONAL),
            None,
            ATTESTATION,
            success_reply("first-key-personal"),
        )
        .status(201),
    ]);

    success_for(
        vault.run(&account, &catalog, &args(PERSONAL, None), None),
        PERSONAL,
        &vault.key_id,
    );
    account.finish();
    catalog.finish();
}

#[test]
fn expired_recovery_followup_gets_one_extra_recovery_sign_in() {
    let vault = Vault::for_scope(PERSONAL, true);
    let mut sign_in = recovery_sign_in(PERSONAL, None);
    sign_in.extend(key_sign_in(PERSONAL, None, "recover_key"));
    let account = StandIn::new(sign_in);
    let catalog = StandIn::new(vec![
        scope_with_other_keys(PERSONAL),
        claim_start(PERSONAL, None, "personal-start", false),
        poll("personal-start", "personal-poll-claimed"),
        recover_post(
            PERSONAL,
            None,
            RECOVERY_FOLLOWUP,
            "attestation-invalid-wrong-account",
        ),
        recover_post(PERSONAL, None, ATTESTATION, "recover-key-personal"),
    ]);

    let mut args = args(PERSONAL, None);
    args.extend(["--catalog-claim-test-age-seconds", "300"]);
    let stdout = success_for(
        vault.run(&account, &catalog, &args, None),
        PERSONAL,
        &vault.key_id,
    );
    assert!(stdout.contains("The recovery approval expired during the GitHub step."));
    assert_eq!(account.requests().len(), 4);
    assert_eq!(catalog.requests().len(), 5);
    account.finish();
    catalog.finish();
}

#[test]
fn recorded_claim_start_refusals_show_next_steps() {
    let attestation_hint = "with the correct scope and organization";
    let account_hint = "needs a fresh human sign-in";
    for (case, code, hint, org) in [
        (
            "start-scope-taken",
            "scope_taken",
            "already been claimed",
            None,
        ),
        (
            "start-scope-reserved",
            "scope_reserved",
            "Choose another scope",
            None,
        ),
        (
            "start-name-not-canonical",
            "name_not_canonical",
            "Use the lowercase GitHub login",
            None,
        ),
        (
            "start-name-invalid",
            "name_invalid",
            "Choose a valid scope",
            None,
        ),
        (
            "start-account-invalid-no-bearer",
            "account_invalid",
            account_hint,
            None,
        ),
        (
            "start-account-invalid-bad-bearer",
            "account_invalid",
            account_hint,
            None,
        ),
        (
            "start-attestation-invalid-wrong-account",
            "attestation_invalid",
            attestation_hint,
            None,
        ),
        (
            "start-attestation-invalid-wrong-scope",
            "attestation_invalid",
            attestation_hint,
            None,
        ),
        (
            "start-attestation-invalid-extra-org",
            "attestation_invalid",
            attestation_hint,
            None,
        ),
        (
            "start-attestation-spent",
            "attestation_spent",
            "already used",
            None,
        ),
        (
            "start-statement-invalid",
            "statement_invalid",
            "Check the scope and --org",
            None,
        ),
        (
            "start-not-org-admin",
            "not_org_admin",
            "Ask an active admin",
            Some(ORG),
        ),
    ] {
        let scope = if org.is_some() {
            ORGANIZATION
        } else {
            PERSONAL
        };
        let vault = Vault::for_scope(scope, true);
        let account = StandIn::new(combined_sign_in(scope, org, false));
        let catalog = StandIn::new(vec![unclaimed(scope), claim_start(scope, org, case, false)]);
        refused(
            vault.run(&account, &catalog, &args(scope, org), None),
            code,
            hint,
        );
        account.finish();
        catalog.finish();
    }
}

#[test]
fn recorded_claim_poll_refusals_stop_before_registration() {
    for (case, code, hint) in [
        (
            "poll-github_login_mismatch",
            "github_login_mismatch",
            "login that matches the scope name",
        ),
        (
            "poll-github_unavailable",
            "github_unavailable",
            "GitHub is temporarily unavailable",
        ),
        (
            "poll-github_not_linked",
            "github_not_linked",
            "login linked to the signed-in CortexKit account",
        ),
        ("poll-not_org_admin", "not_org_admin", "Ask an active admin"),
        (
            "poll-account_unavailable",
            "account_unavailable",
            "account service is temporarily unavailable",
        ),
        ("poll-scope_taken", "scope_taken", "already been claimed"),
        (
            "poll-invitation_invalid",
            "invitation_invalid",
            "Use a valid invitation",
        ),
        ("poll-unknown", "not_found", "attempt no longer exists"),
    ] {
        let vault = Vault::for_scope(PERSONAL, true);
        let account = StandIn::new(combined_sign_in(PERSONAL, None, false));
        let catalog = StandIn::new(vec![
            unclaimed(PERSONAL),
            claim_start(PERSONAL, None, "personal-start", false),
            poll("personal-start", case),
        ]);
        refused(
            vault.run(&account, &catalog, &args(PERSONAL, None), None),
            code,
            hint,
        );
        account.finish();
        catalog.finish();
    }
}

#[test]
fn claim_poll_reports_storage_limit_without_registering_a_key() {
    let vault = Vault::for_scope(PERSONAL, true);
    let account = StandIn::new(combined_sign_in(PERSONAL, None, false));
    let start = &deletion_sample("reclaim-storage-limit-start").reply;
    let refused_poll = deletion_sample("reclaim-storage-limit-poll");
    let catalog = StandIn::new(vec![
        unclaimed(PERSONAL),
        start.apply(claim_start_request(PERSONAL, None, None)),
        refused_poll
            .reply
            .apply(poll_request(&refused_poll.request.path)),
    ]);
    refused(
        vault.run(&account, &catalog, &args(PERSONAL, None), None),
        "storage_limit",
        "Claiming this name would exceed your storage limit. The name was not claimed.",
    );
    account.finish();
    catalog.finish();
}

#[test]
fn catalog_deletion_envelopes_use_terminal_messages_and_exit_codes() {
    let scope_path = format!("/v1/scopes/{PERSONAL}");
    // The browser receives these envelopes at claim completion. The CLI doesn't
    // call that route; replay its replies through the CLI's catalog error paths.
    let deleted = &deletion_sample("claim-completion-account-deleted").reply;
    let pending = &deletion_sample("claim-completion-deletion-pending").reply;
    for (stage, steps, code, message) in [
        (
            "claim start",
            vec![
                scope_with_other_keys(PERSONAL),
                deleted.apply(claim_start_request(PERSONAL, None, None)),
            ],
            5,
            "This account no longer exists.",
        ),
        (
            "claim completion",
            vec![
                scope_with_other_keys(PERSONAL),
                claim_start(PERSONAL, None, "personal-start", false),
                pending.apply(poll("personal-start", "personal-poll-claimed")),
            ],
            6,
            "This account is being deleted.",
        ),
        (
            "key recovery",
            vec![
                scope_with_other_keys(PERSONAL),
                claim_start(PERSONAL, None, "start-scope-taken", false),
                deleted.apply(key_post(
                    format!("{scope_path}/keys/recover"),
                    None,
                    RECOVERY_FOLLOWUP,
                    Value::Null,
                )),
            ],
            5,
            "This account no longer exists.",
        ),
    ] {
        let vault = Vault::for_scope(PERSONAL, true);
        let account = StandIn::new(recovery_sign_in(PERSONAL, None));
        let catalog = StandIn::new(steps);
        let out = vault.run(&account, &catalog, &args(PERSONAL, None), None);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{stage}: {stderr}");
        assert!(
            stderr.contains(&format!("ck account: {message}")),
            "{stage}: {stderr}"
        );
        account.finish();
        catalog.finish();
    }
}

#[test]
fn deletion_refusals_end_catalog_claim_and_key_requests() {
    for stage in ["claim", "poll", "callback", "first-key"] {
        let vault = Vault::for_scope(PERSONAL, true);
        let account_steps = if stage == "first-key" {
            single_key_sign_in(PERSONAL, None)
        } else {
            combined_sign_in(PERSONAL, None, false)
        };
        let account = StandIn::new(account_steps);
        let mut steps = vec![unclaimed(PERSONAL)];
        let mut code = 5;
        match stage {
            "claim" => {
                let path = format!("/v1/scopes/{PERSONAL}/claim/github-user");
                steps.push(
                    Step::new("POST", path, Value::Null).refusal(409, "account_deletion_pending"),
                );
                code = 6;
            }
            "poll" | "callback" => {
                steps.push(claim_start(PERSONAL, None, "personal-start", false));
                let start: Value =
                    serde_json::from_str(body(&claim_sample("personal-start")["reply"])).unwrap();
                let path = format!("/v1/claims/{}", start["attempt_id"].as_str().unwrap());
                let step = Step::new(
                    "GET",
                    path,
                    json!({"state":"refused", "reason":"account_deletion_pending"}),
                );
                if stage == "callback" {
                    code = 6;
                    steps.push(step);
                } else {
                    steps.push(step.refusal(403, "account_deleted"));
                }
            }
            "first-key" => {
                steps[0] = listed_scope(format!("/v1/scopes/{PERSONAL}"), json!([]));
                steps.push(
                    Step::new("POST", first_path(PERSONAL), Value::Null)
                        .refusal(403, "account_deleted"),
                );
            }
            _ => unreachable!(),
        }
        let catalog = StandIn::new(steps);
        let out = vault.run(&account, &catalog, &args(PERSONAL, None), None);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "{stage}: {stderr}");
        assert!(
            stderr.contains(if code == 5 {
                "ck account forget"
            } else {
                "ck account delete --cancel"
            }),
            "{stage}: {stderr}"
        );
        account.finish();
        catalog.finish();
    }
}

#[test]
fn browser_refusals_that_leave_attempt_pending_do_not_stop_polling_before_expired() {
    let vault = Vault::for_scope(PERSONAL, true);
    let account = StandIn::new(combined_sign_in(PERSONAL, None, false));
    let catalog = StandIn::new(vec![
        unclaimed(PERSONAL),
        claim_start(PERSONAL, None, "personal-start", false),
        // Invalid state and missing code are browser errors; the API still says pending.
        poll("personal-start", "poll-invalid_state").header("Retry-After", "0"),
        poll("personal-start", "poll-missing_code").header("Retry-After", "0"),
        poll("personal-start", "poll-attempt_expired"),
    ]);
    refused(
        vault.run(&account, &catalog, &args(PERSONAL, None), None),
        "attempt_expired",
        "The GitHub step didn't finish in time; run the command again",
    );
    account.finish();
    catalog.finish();
}

#[test]
fn replayed_browser_callback_can_leave_the_claimed_poll_unchanged() {
    let org = Some(ORG);
    let vault = Vault::for_scope(ORGANIZATION, true);
    let account = StandIn::new(combined_sign_in(ORGANIZATION, org, false));
    let catalog = StandIn::new(vec![
        unclaimed(ORGANIZATION),
        claim_start(ORGANIZATION, org, "org-start", false),
        poll("org-start", "poll-attempt_not_pending"),
        key_post(
            first_path(ORGANIZATION),
            org,
            FOLLOWUP,
            success_reply("first-key-org"),
        )
        .status(201),
    ]);
    success_for(
        vault.run(&account, &catalog, &args(ORGANIZATION, org), None),
        ORGANIZATION,
        &vault.key_id,
    );
    account.finish();
    catalog.finish();
}
