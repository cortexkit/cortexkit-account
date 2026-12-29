use super::*;
use std::{
    process::{Command, Output},
    time::{Duration, Instant},
};

const HINT: &str =
    "Connected Devices on this computer is in your account already, so you can allow it here:";
const ON_ITS_OWN: &str = "It turns on by itself at ";
const PLANNED_MS: u64 = 4_071_081_600_000;

fn waiting_setup(home: &StateHome, login: bool, state: &str) -> StandIn {
    fn status(state: &str) -> Step {
        let mut view = machine_enrollment(ENROLLMENT_ID, COMPUTER_PUBLIC, state);
        view["created_at_ms"] = json!((PLANNED_MS - 172_800_000).to_string());
        view["activate_after_ms"] = json!(PLANNED_MS.to_string());
        Step::new(
            "GET",
            format!("/v1/machine/enrollments/{ENROLLMENT_ID}"),
            json!({"enrollment": view, "retry_after_s": 1}),
        )
        .expect(|request| assert_eq!(request.bearer(), Some("waiting.token")))
    }

    let mut steps = Vec::new();
    if login {
        steps.push(
            Step::new("POST", "/v1/machine/token/challenge", Value::Null)
                .refusal(403, "device_pending"),
        );
    }
    steps.push(status(state));
    if login && state == "pending" {
        steps.push(status("cancelled"));
    }
    let service = StandIn::new(steps);
    let mut pending = pending_state("waiting.token", None);
    pending.target_machine_key_id = Some(KEY_ID.into());
    pending.service_origin = Some(service.base.clone());
    cortexkit_account_cli::enrollment_state::save(&home.enrollment_path(), &pending).unwrap();
    service
}

fn command(
    home: &StateHome,
    service: &StandIn,
    args: &[&str],
    reply: &str,
) -> (Output, Option<String>) {
    let helper = home._dir.path().join("ck");
    let calls = home._dir.path().join("ck-calls");
    fs::write(
        &helper,
        r#"#!/bin/sh
printf '%s\n' "$*" >> "$CK_CALLS"
[ "$*" = 'callosum join status' ] || exit 1
[ "$CK_REPLY" != slow ] || exec sleep 30
printf '%s\n' "$CK_REPLY"
"#,
    )
    .unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["--base-url", &service.base])
        .args(args)
        .env(platform::STATE_ENV, home._dir.path())
        .env("CK_AUTH_BIN", home._dir.path().join("ck-auth"))
        .env("CK_BIN", helper)
        .env("CK_CALLS", &calls)
        .env("CK_REPLY", reply)
        .env("CK_ACCOUNT_TEST_WAIT_LOG", home._dir.path().join("waits"))
        .output()
        .unwrap();
    (output, fs::read_to_string(calls).ok())
}

fn same_account() -> String {
    json!({"state": "active", "account": ACCOUNT}).to_string()
}

fn assert_hint(text: &str) {
    let hint = format!("{HINT} `ck callosum devices approve join {ENROLLMENT_ID}`");
    assert!(text.lines().any(|line| line == hint), "{text}");
    assert!(
        text.find(&hint).unwrap() < text.find(ON_ITS_OWN).unwrap(),
        "{text}"
    );
}

#[test]
fn login_and_resumed_account_key_wait_offer_approval_on_this_computer() {
    for args in [&["login"][..], &["login", "--pair", "--resume"][..]] {
        let home = StateHome::with_machine();
        let service = waiting_setup(&home, true, "pending");
        let (output, calls) = command(&home, &service, args, &same_account());
        assert_hint(&String::from_utf8_lossy(&output.stdout));
        assert_eq!(calls.as_deref(), Some("callosum join status\n"));
        service.finish();
    }
}

#[test]
fn waiting_status_offers_local_approval_only_for_active_connected_devices_in_this_account() {
    let mut baseline = None;
    for (reply, should_hint) in [
        (String::new(), false),
        (same_account(), true),
        (
            json!({"state": "active", "account": "01GRZ3NDEKTSV4RRFFQ69G5FAV"}).to_string(),
            false,
        ),
        (json!({"state": "active"}).to_string(), false),
        (
            json!({"state": "pending", "account": ACCOUNT}).to_string(),
            false,
        ),
        ("not a join status".into(), false),
        ("slow".into(), false),
    ] {
        let home = StateHome::with_machine();
        let service = waiting_setup(&home, false, "pending");
        let started = Instant::now();
        let (output, calls) = command(&home, &service, &["status"], &reply);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_eq!(calls.as_deref(), Some("callosum join status\n"));
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(ON_ITS_OWN), "{text}");
        if should_hint {
            assert_hint(&text);
        } else if let Some(baseline) = &baseline {
            assert_eq!(&text, baseline, "{reply:?}");
        } else {
            assert!(!text.contains(HINT), "{text}");
            baseline = Some(text);
        }
        if reply == "slow" {
            assert!(started.elapsed() < Duration::from_secs(10));
        }
        service.finish();
    }
}

#[test]
fn json_and_ended_requests_do_not_probe_for_local_approval() {
    for (args, state) in [
        (&["status", "--json"][..], "pending"),
        (&["login", "--pair", "--resume", "--json"][..], "pending"),
        (&["status"][..], "active"),
        (&["status"][..], "cancelled"),
        (&["login"][..], "cancelled"),
    ] {
        let home = StateHome::with_machine();
        let service = waiting_setup(&home, args[0] == "login", state);
        let (output, calls) = command(&home, &service, args, &same_account());
        assert_eq!(calls, None, "{args:?} {state}");
        let shown = String::from_utf8(output.stdout).unwrap();
        assert!(!shown.contains(HINT), "{shown}");
        if args == ["status", "--json"] {
            assert_eq!(shown, format!("{{\"signed_in\":false,\"account_id\":null,\"methods\":null,\"computer\":null,\"deletion\":null,\"reachable\":false,\"error\":null,\"joining\":{{\"state\":\"waiting\",\"account_id\":\"{ACCOUNT}\",\"by_itself_at_ms\":{PLANNED_MS}}}}}\n"));
        } else if args.last() == Some(&"--json") {
            let events = shown
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .collect::<Vec<_>>();
            assert!(
                events.contains(&json!({"event": "waiting", "for": "approval"})),
                "{shown}"
            );
        }
        service.finish();
    }
}
