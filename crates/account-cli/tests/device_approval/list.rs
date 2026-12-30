//! What `devices list` shows, folds, leaves out and acknowledges. The requests, removals,
//! merges and deletions start from recorded service replies; the tests change their names,
//! states and times.

use super::*;
use cortexkit_account_cli::notice::{local_moment, local_time};

const DAY: u64 = 24 * 60 * 60 * 1000;

/// The id the service would give something it makes at `ms`: the time, then `n`.
fn id_at(ms: u64, n: u8) -> String {
    const DIGITS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let time: String = (0..10)
        .rev()
        .map(|place| DIGITS[(ms >> (5 * place)) as usize & 31] as char)
        .collect();
    format!("{time}{n:016}")
}

fn set_times(view: &mut Value, requested: u64, due_field: &str) {
    view["created_at_ms"] = json!(requested.to_string());
    view[due_field] = json!((requested + 2 * DAY).to_string());
}

fn request(n: u8, name: &str, state: &str, requested: u64) -> Value {
    let flow: Value = serde_json::from_str(include_str!(
        "../fixtures/device-approval-pair/pair-flow.json"
    ))
    .unwrap();
    let mut view = flow["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|case| serde_json::from_str::<Value>(case["reply"]["body"].as_str()?).ok())
        .find(|body| body["enrollment"]["state"] == "pending")
        .unwrap()["enrollment"]
        .clone();
    view["enrollment_id"] = json!(id_at(requested, n));
    view["account"] = json!(ACCOUNT);
    view["device_name"] = json!(name);
    view["state"] = json!(state);
    view["state_version"] = json!(if state == "pending" { "1" } else { "2" });
    view["installation_acknowledged"] = json!(state == "active");
    set_times(&mut view, requested, "activate_after_ms");
    view
}

fn removal(n: u8, name: &str, state: &str, requested: u64) -> Value {
    let mut view = reply_removal(&reply_vector("D", Some("authorize")), state);
    view["removal_id"] = json!(id_at(requested, n));
    view["device_name"] = json!(name);
    view["state_version"] = json!(if state == "pending" { "1" } else { "2" });
    view["external_cleanup_pending"] = json!(false);
    set_times(&mut view, requested, "execute_after_ms");
    view
}

fn merge(n: u8, state: &str, requested: u64) -> Value {
    let replies: Vec<Value> = serde_json::from_str(include_str!(
        "../fixtures/device-approval-server/merge-list-replies.json"
    ))
    .unwrap();
    let two = replies.iter().find(|r| r["case"] == "two-item").unwrap();
    let body: Value = serde_json::from_str(two["reply_bytes"].as_str().unwrap()).unwrap();
    // In the recorded pending merge, this account is the one that stays.
    let mut view = body["merges"][1].clone();
    view["merge_id"] = json!(id_at(requested, n));
    view["state"] = json!(state);
    view["state_version"] = json!(if state == "pending" { "1" } else { "2" });
    set_times(&mut view, requested, "execute_after_ms");
    view
}

fn deletion(n: u8, state: &str, reason: Option<&str>, requested: u64) -> Value {
    let recorded: Value =
        serde_json::from_str(include_str!("../fixtures/account-deletion-v1/account.json")).unwrap();
    let inbox = recorded["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "computer-inbox-opt-in")
        .unwrap();
    let body: Value = serde_json::from_str(inbox["reply"]["body"].as_str().unwrap()).unwrap();
    let mut view = body["notices"][1]["deletion"].clone();
    view["account"] = json!(ACCOUNT);
    view["deletion_id"] = json!(id_at(requested, n));
    view["state"] = json!(state);
    view["state_version"] = json!(if state == "pending" { "1" } else { "2" });
    view["cancel_reason"] = json!(reason);
    set_times(&mut view, requested, "execute_after_ms");
    view
}

/// The notice of `view`, made by the service at `ms`.
fn told(n: u8, view: &Value, ms: u64) -> Value {
    let (kind, member, id) = [
        ("device-approval-v1", "enrollment", "enrollment_id"),
        ("device-removal-v1", "removal", "removal_id"),
        ("device-merge-v1", "merge", "merge_id"),
        ("account-deletion-v1", "deletion", "deletion_id"),
    ]
    .into_iter()
    .find(|(_, _, id)| view.get(id).is_some())
    .unwrap();
    let mut notice = json!({
        "notice_id": id_at(ms, n), "server_seq": n.to_string(), "kind": kind,
        "operation_id": view[id], "state_version": view["state_version"],
    });
    if member != "deletion" {
        for empty in ["enrollment", "removal", "merge"] {
            notice[empty] = Value::Null;
        }
    }
    notice[member] = view.clone();
    notice
}

#[derive(Default)]
struct Inbox {
    requests: Vec<Value>,
    removals: Vec<Value>,
    merges: Vec<Value>,
    notices: Vec<Value>,
    computers: Vec<Value>,
    /// The service refuses to list the computers.
    computers_unreadable: bool,
}

impl Inbox {
    fn steps(&self, acknowledged: &[u8]) -> Vec<Step> {
        let mut steps = token_steps();
        steps.extend([
            Step::new(
                "GET",
                "/v1/machine/approvals",
                json!({"enrollments": self.requests, "cursor": null}),
            ),
            Step::new(
                "GET",
                "/v1/machine/removals",
                json!({"removals": self.removals, "cursor": null}),
            ),
            Step::new(
                "GET",
                "/v1/machine/notices?accept=account-deletion-v1",
                json!({"notices": self.notices, "cursor": null}),
            ),
            Step::new(
                "GET",
                "/v1/machine/merges",
                json!({"merges": self.merges, "cursor": null}),
            ),
            if self.computers_unreadable {
                linked_keys_step(json!([])).refusal(503, "approval_unavailable")
            } else {
                linked_keys_step(json!(self.computers))
            },
        ]);
        for seq in acknowledged {
            let seq = seq.to_string();
            let notice = self
                .notices
                .iter()
                .find(|notice| notice["server_seq"] == seq.as_str())
                .unwrap();
            let id = notice["notice_id"].as_str().unwrap();
            steps.push(Step::new(
                "POST",
                format!("/v1/machine/notices/{id}/ack"),
                json!({"acknowledged": true, "notice_id": id, "server_seq": seq}),
            ));
        }
        steps
    }

    /// The page, after checking that the command acknowledged exactly the notices with these
    /// numbers, in this order. The stand-in refuses every other request.
    async fn list(&self, all: bool, acknowledged: &[u8]) -> String {
        let _home = StateHome::with_machine();
        let server = StandIn::new(self.steps(acknowledged));
        let client = server.client();
        let terminal = Scripted::new(&[]);
        assert_eq!(terminal.now_ms(), NOW);
        devices(&server, &client)
            .list(&terminal, all)
            .await
            .unwrap();
        server.finish();
        let shown = terminal.shown.lock().unwrap().clone();
        shown
    }
}

#[cfg(feature = "test-seam")]
fn run_text_list(home: &std::path::Path, server: &StandIn) -> std::process::Output {
    machine_state()
        .save(&home.join("cortexkit/account/machine.json"))
        .unwrap();
    std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["--base-url", &server.base, "devices", "list"])
        .env(platform::STATE_ENV, home)
        .env("CK_AUTH_BIN", fake_vault(home))
        .env("CK_BIN", callosum_list_helper_path(home))
        .output()
        .unwrap()
}

#[cfg(feature = "test-seam")]
#[test]
fn text_list_retries_an_old_service_without_linked_query_or_local_helper() {
    let home = temp_state_home();
    let mut steps = Inbox::default().steps(&[]);
    *steps.last_mut().unwrap() = linked_keys_step(json!([])).refusal(400, "invalid_request");
    steps.push(keys_step(json!([live_key(
        KEY_ID,
        "Text list computer",
        None
    )])));
    let helper = callosum_list_helper(home.path(), json!({"no_reply":true}));
    let server = StandIn::new(steps);
    let output = run_text_list(home.path(), &server);
    let requests = server.requests();
    server.finish();
    let key_reads: Vec<_> = requests
        .iter()
        .filter(|request| request.path == "/v1/machine/keys")
        .collect();
    assert_eq!(key_reads.len(), 2);
    assert_eq!(key_reads[0].query.as_deref(), Some("linked=1"));
    assert_eq!(key_reads[1].query, None);
    assert!(!helper.with_file_name("callosum-called").exists());
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("Text list computer"));
}

#[cfg(feature = "test-seam")]
#[test]
fn text_list_joins_by_public_key_and_cleans_connected_names_in_rows_and_notices() {
    let home = temp_state_home();
    let (own, other) = ("01".repeat(32), "02".repeat(32));
    let now = machine::now_ms();
    let mut leaving = removal(1, "Old notice name", "pending", now);
    leaving["target_device_id"] = json!(OTHER_KEY_ID);
    let inbox = Inbox {
        computers: vec![
            linked_key(live_key(KEY_ID, "host-name", None), &own),
            linked_key(live_key(OTHER_KEY_ID, "host-name", None), &other),
            // Both names of this one are the same, so it's shown once.
            linked_key(
                live_key(ENROLLMENT_ID, "host-name-2", None),
                &"04".repeat(32),
            ),
        ],
        notices: vec![told(2, &leaving, now)],
        ..Inbox::default()
    };
    let helper = callosum_list_helper(
        home.path(),
        json!({"reply":{"devices":[
            {"public_key":other,"name":"Be\u{1b}e\nch\u{202e}"},
            {"public_key":"03".repeat(32),"name":"host-name"},
            {"public_key":"04".repeat(32),"name":"host-name-2"},
            {"public_key":own,"name":"Oak"},
        ]}}),
    );
    let server = StandIn::new(inbox.steps(&[2]));
    let output = run_text_list(home.path(), &server);
    server.finish();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(
        text.contains(&format!("Oak (host-name) ({KEY_ID}) (this computer)")),
        "{text}"
    );
    assert!(
        text.contains(&format!("Beech (host-name) ({OTHER_KEY_ID})")),
        "{text}"
    );
    assert!(
        text.contains(&format!("host-name-2 ({ENROLLMENT_ID})")),
        "{text}"
    );
    assert!(
        text.contains("The computer \"Beech (host-name)\""),
        "{text}"
    );
    assert!(!text.contains("Old notice name"), "{text}");
    assert!(!text.contains(['\x1b', '\u{202e}']));
    assert_eq!(
        fs::read_to_string(helper.with_file_name("callosum-called"))
            .unwrap()
            .lines()
            .count(),
        1
    );
}

#[cfg(feature = "test-seam")]
#[test]
fn text_list_silently_keeps_account_names_when_local_names_are_unusable() {
    let id = "01".repeat(32);
    for step in [
        None,
        Some(json!({"raw_reply":"bad JSON"})),
        Some(json!({"recorded":{"exit":1,"stdout":"bogus name","stderr":"private diagnostic"}})),
        // A list that the helper itself calls failed.
        Some(json!({"recorded":{"exit":1,"stdout":
            json!({"devices":[{"public_key":id,"name":"Failed"}]}).to_string(),"stderr":""}})),
        Some(json!({"reply":{"devices":[{"name":"Old helper without keys"}]}})),
        Some(
            json!({"reply":{"devices":[{"public_key":id,"name":"One"},{"public_key":id,"name":"Two"},{"public_key":id,"name":"One"}]}}),
        ),
        Some(json!({"no_reply":true})),
    ] {
        let home = temp_state_home();
        let helper = step
            .as_ref()
            .map(|step| callosum_list_helper(home.path(), step.clone()));
        let server = StandIn::new(
            Inbox {
                computers: vec![linked_key(live_key(KEY_ID, "Account name", None), &id)],
                ..Inbox::default()
            }
            .steps(&[]),
        );
        let start = std::time::Instant::now();
        let output = run_text_list(home.path(), &server);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "local helper held up the list"
        );
        server.finish();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let text = std::str::from_utf8(&output.stdout).unwrap();
        assert!(
            text.contains(&format!("  Account name ({KEY_ID}) (this computer)")),
            "{text}"
        );
        assert_eq!(text.lines().count(), 6, "{text}");
        if let Some(helper) = helper {
            assert!(helper.with_file_name("callosum-called").exists());
        }
    }
}

#[cfg(feature = "test-seam")]
#[test]
fn closed_devices_list_stdout_fails_only_for_a_page_that_acknowledges_notices() {
    let home = temp_state_home();
    machine_state()
        .save(&home.path().join("cortexkit/account/machine.json"))
        .unwrap();
    let vault = fake_vault(home.path());
    let pending = request(1, "Kitchen laptop", "pending", NOW - DAY);
    let notice = told(1, &pending, NOW);
    for (notices, closed, acks, code) in [
        (vec![], true, &[][..], 0),
        (vec![notice.clone()], true, &[][..], 1),
        (vec![notice.clone()], false, &[1][..], 0),
    ] {
        let server = StandIn::new(
            Inbox {
                notices,
                ..Inbox::default()
            }
            .steps(acks),
        );
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command
            .args(["--base-url", &server.base, "devices", "list"])
            .env(platform::STATE_ENV, home.path())
            .env("CK_AUTH_BIN", &vault)
            .env("CK_BIN", home.path().join("absent-ck"));
        if closed {
            command.stdout(platform::closed_stdout());
        }
        let output = command.output().unwrap();
        server.finish();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        if code == 0 {
            assert!(output.stderr.is_empty(), "{output:?}");
        } else {
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .starts_with("ck account: The output could not be written: "),
                "{output:?}"
            );
        }
        if !closed {
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.starts_with("Computers in your account:\n"), "{text}");
            assert!(text.contains("Kitchen laptop"), "{text}");
        }
    }
}

fn lines_with(text: &str, part: &str) -> usize {
    text.lines().filter(|line| line.contains(part)).count()
}

#[tokio::test]
async fn the_computers_come_first_and_this_computer_leads_them() {
    let text = Inbox {
        requests: vec![request(1, "Kitchen laptop", "pending", NOW - DAY)],
        computers: vec![
            live_key(OTHER_KEY_ID, "Studio", None),
            live_key(KEY_ID, "Here", None),
        ],
        ..Inbox::default()
    }
    .list(false, &[])
    .await;
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines[0], "Computers in your account:", "{text}");
    assert!(lines[1].contains("Here ("), "{text}");
    assert!(lines[1].contains("(this computer)"), "{text}");
    assert!(lines[2].contains("Studio ("), "{text}");
    assert_eq!(lines[3], "", "{text}");
    assert_eq!(lines[4], "Waiting or in progress:", "{text}");
}

/// Something that can still change who has access is shown in full, however old it is, and
/// whether a list or only a notice mentions it.
#[tokio::test]
async fn age_never_hides_what_is_waiting_or_in_progress() {
    let long_ago = NOW - 400 * DAY;
    let mut failed = request(2, "Failed laptop", "active", long_ago);
    failed["projection_failure"] = json!("enroll_limit");
    failed["installation_acknowledged"] = json!(false);
    let told_request = request(3, "Told laptop", "pending", long_ago);
    let told_removal = removal(4, "Told server", "pending", long_ago);
    let told_merge = merge(5, "pending", long_ago);
    let told_deletion = deletion(6, "pending", None, long_ago);
    let not_done = deletion(7, "cancelled", Some("org_admin_required"), long_ago);
    let mut half_removed = removal(8, "Half removed", "removed", long_ago);
    half_removed["external_cleanup_pending"] = json!(true);
    let inbox = Inbox {
        requests: vec![request(1, "Listed laptop", "pending", long_ago), failed],
        removals: vec![
            removal(1, "Listed server", "pending", long_ago),
            removal(2, "Leaving server", "retiring", long_ago),
            half_removed,
        ],
        merges: vec![merge(1, "closing", long_ago)],
        notices: vec![
            told(3, &told_request, long_ago),
            told(4, &told_removal, long_ago),
            told(5, &told_merge, long_ago),
            told(6, &told_deletion, long_ago),
            told(7, &not_done, long_ago),
        ],
        ..Inbox::default()
    };
    let text = inbox.list(false, &[3, 4, 5]).await;
    for part in [
        "It calls itself \"Listed laptop\".",
        "was let into your account, but could not be added. It calls itself \"Failed laptop\".",
        "because your account is at its device limit.",
        "It calls itself \"Told laptop\".",
        "The computer \"Listed server\" is going to be removed from your account.",
        "The computer \"Told server\" is going to be removed from your account.",
        "The computer \"Leaving server\" is being removed from your account.",
        "Another account is going to be merged into yours.",
        "Another account is being merged into yours.",
        "Account deletion is pending",
        "To cancel, run `ck account delete --cancel`.",
        "because you are the only admin of an organization",
        "The computer \"Half removed\" was removed. Other services are still being told.",
    ] {
        assert_eq!(lines_with(&text, part), 1, "{part}: {text}");
    }
    // Their time passed long ago, and nothing holds them back.
    let now = "It joins by itself any moment now unless cancelled.";
    assert_eq!(lines_with(&text, now), 2, "{text}");
    for view in [&inbox.requests[0], &told_request] {
        let id = view["enrollment_id"].as_str().unwrap();
        for command in ["approve", "cancel"] {
            let command = format!("ck account devices {command} {id}");
            assert_eq!(lines_with(&text, &command), 1, "{text}");
        }
    }
    for view in [&inbox.removals[0], &told_removal] {
        let id = view["removal_id"].as_str().unwrap();
        let command = format!("ck account devices removal-cancel {id}");
        assert_eq!(lines_with(&text, &command), 1, "{text}");
    }
    assert!(!text.contains("older entr"), "{text}");
}

/// Only a removal that is still pending may say that it can be cancelled.
#[tokio::test]
async fn each_state_has_one_sentence_that_is_true_in_it() {
    let requested = NOW - DAY;
    let on = local_time(requested);
    let due = local_moment(requested + 2 * DAY);
    let mut rotated = removal(9, "Phone", "rotated", requested);
    rotated["kind"] = json!("rotate-token");
    // Only a Connected Devices target can get a new access key. Its views come with another
    // key, so this one borrows the keys of the recorded pair.
    let device = request(9, "Phone", "pending", requested);
    let (x25519, ed25519) = (
        device["x25519_pubkey_hex"].as_str().unwrap(),
        device["ed25519_pubkey_hex"].as_str().unwrap(),
    );
    rotated["target_roster"] = json!("rendezvous");
    rotated["target_device_id"] = json!(x25519);
    rotated["x25519_pubkey_hex"] = json!(x25519);
    rotated["ed25519_pubkey_hex"] = json!(ed25519);
    rotated["target_approval_fingerprint"] =
        rendezvous_enrollment(x25519, ed25519)["fingerprint"].clone();
    let rotation = |state: &str| {
        let mut view = rotated.clone();
        view["state"] = json!(state);
        view
    };
    let mut fenced = removal(1, "Old", "retiring", requested);
    fenced["owner_fenced"] = json!(true);
    let mut unfenced = fenced.clone();
    unfenced["owner_fenced"] = json!(false);
    for (view, sentence) in [
        (request(1, "Old", "pending", requested), format!("It joins by itself at {due} unless cancelled.")),
        (request(1, "Old", "active", requested), format!("The computer \"Old\" joined your account. Requested on {on}.")),
        (request(1, "Old", "cancelled", requested), format!("The request of the computer \"Old\" to join your account was cancelled. Requested on {on}.")),
        (removal(1, "Old", "pending", requested), format!("It loses access at {due} unless cancelled.")),
        (fenced, "It has lost access. The rest is being cleaned up, so this can no longer be cancelled.".into()),
        (unfenced, "This has started and can no longer be cancelled.".into()),
        (removal(1, "Old", "removed", requested), format!("The computer \"Old\" was removed. Requested on {on}.")),
        (removal(1, "Old", "cancelled", requested), format!("The removal of the computer \"Old\" was cancelled. Requested on {on}.")),
        (removal(1, "Old", "superseded", requested), format!("The removal of the computer \"Old\" was overtaken by a newer change. Requested on {on}.")),
        (rotation("pending"), format!("The old key stops working at {due} unless cancelled.")),
        (rotation("retiring"), "This has started and can no longer be cancelled.".into()),
        (rotation("rotated"), format!("The access key of the device \"Phone\" was replaced. Requested on {on}.")),
        (rotation("cancelled"), format!("The replacement of the access key of the device \"Phone\" was cancelled. Requested on {on}.")),
        (merge(1, "pending", requested), format!("It happens at {due} unless cancelled.")),
        (merge(1, "closing", requested), "This has started and can no longer be cancelled.".into()),
        (merge(1, "merged", requested), format!("Another account was merged into yours. Requested on {on}.")),
        (merge(1, "cancelled", requested), format!("A merge of another account into yours was cancelled. Requested on {on}.")),
        (deletion(1, "pending", None, requested), format!("Account deletion is pending (not before {due}).")),
        (deletion(1, "cancelled", Some("requested"), requested), format!("A deletion requested on {on} was cancelled. Nothing is pending.")),
    ] {
        let state = view["state"].as_str().unwrap().to_owned();
        let is_deletion = view.get("deletion_id").is_some();
        let text = Inbox {
            notices: vec![told(1, &view, requested)],
            ..Inbox::default()
        }
        .list(false, if is_deletion { &[] } else { &[1] })
        .await;
        assert_eq!(lines_with(&text, &sentence), 1, "{state}: {text}");
        assert_eq!(
            text.contains("unless cancelled"),
            state == "pending" && !is_deletion,
            "{state}: {text}"
        );
        assert_eq!(
            text.contains("Nothing is waiting for approval, removal or linking."),
            !matches!(state.as_str(), "pending" | "retiring" | "closing"),
            "{state}: {text}"
        );
    }
}

/// The service says nothing more after an approval, so only the computer's key shows that it
/// came in. Without that key nobody knows, also if the list of keys can't be read. The page then
/// offers the cancellation, and names both removals for the case that it is refused.
#[tokio::test]
async fn an_approved_computer_can_be_cancelled_until_it_is_known_to_be_in() {
    let long_ago = NOW - 400 * DAY;
    let mut approved = request(1, "Closed laptop", "active", long_ago);
    approved["installation_acknowledged"] = json!(false);
    let key_id = approved["machine"]["key_id"].as_str().unwrap().to_owned();
    let command = format!(
        "ck account devices cancel {}",
        approved["enrollment_id"].as_str().unwrap()
    );
    let start = request(1, "Closed laptop", "pending", long_ago);
    let notices = vec![told(1, &start, long_ago), told(2, &approved, long_ago)];
    let mut left = removal(3, "Closed laptop", "removed", NOW - DAY);
    left["target_device_id"] = json!(key_id);
    let mut removed = live_key(&key_id, "Closed laptop", None);
    removed["revoked_at_ms"] = json!(NOW);
    let live = live_key(&key_id, "Closed laptop", None);
    for (computers, removals, unreadable, open) in [
        (vec![live_key(KEY_ID, "Here", None)], vec![], false, true),
        (vec![], vec![], true, true),
        (vec![live], vec![], false, false),
        (vec![removed], vec![], false, false),
        (vec![], vec![left], false, false),
    ] {
        let inbox = Inbox {
            notices: notices.clone(),
            computers,
            removals,
            computers_unreadable: unreadable,
            ..Inbox::default()
        };
        let text = inbox.list(false, if open { &[1, 2] } else { &[] }).await;
        for part in [
            command.as_str(),
            "was let into your account. It may be in already. It calls itself \"Closed laptop\".",
            "If the answer says that it is in already, remove it: ck account devices remove <name> for your account, and ck callosum devices remove <device> for Connected Devices",
        ] {
            assert_eq!(lines_with(&text, part), usize::from(open), "{text}");
        }
        let all = inbox.list(true, &[1, 2]).await;
        for (part, shown) in [
            ("\"Closed laptop\" joined your account.", !open),
            (
                "\"Closed laptop\" was let into your account and may be in already.",
                open,
            ),
        ] {
            assert_eq!(lines_with(&all, part), usize::from(shown), "{all}");
        }
    }
}

/// The service lets somebody cancel after the approval only while the computer isn't in. So the
/// approval in between was no join, and the history must not call it one.
#[tokio::test]
async fn a_request_cancelled_after_its_approval_never_joined() {
    let requested = NOW - DAY;
    let mut approved = request(1, "Kitchen laptop", "active", requested);
    approved["installation_acknowledged"] = json!(false);
    let mut cancelled = request(1, "Kitchen laptop", "cancelled", requested);
    cancelled["state_version"] = json!("3");
    let text = Inbox {
        notices: vec![
            told(
                1,
                &request(1, "Kitchen laptop", "pending", requested),
                requested,
            ),
            told(2, &approved, requested),
            told(3, &cancelled, requested),
        ],
        ..Inbox::default()
    }
    .list(true, &[1, 2, 3])
    .await;
    let (_, notices) = text.split_once("\nAll notices, oldest first:\n").unwrap();
    let lines: Vec<_> = notices.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    for (line, part) in lines.iter().zip([
        "asked to join your account",
        "was approved for your account, but wasn't in yet.",
        "to join your account was cancelled.",
    ]) {
        assert!(line.contains(part), "{text}");
    }
    assert!(!text.contains("joined your account"), "{text}");
    assert!(!text.contains("may be in already"), "{text}");
}

/// The commands on this page work only in this computer's own account.
#[tokio::test]
async fn nothing_of_another_account_comes_with_a_command() {
    let mut approved = request(1, "Closed laptop", "active", NOW - DAY);
    approved["installation_acknowledged"] = json!(false);
    let pending = deletion(2, "pending", None, NOW - DAY);
    for own in [true, false] {
        let (mut approved, mut pending) = (approved.clone(), pending.clone());
        if !own {
            approved["account"] = json!("01K00000000000000000000F99");
            pending["account"] = json!("01K00000000000000000000F99");
        }
        let text = Inbox {
            notices: vec![told(1, &approved, NOW - DAY), told(2, &pending, NOW - DAY)],
            ..Inbox::default()
        }
        .list(false, &[1])
        .await;
        for command in ["ck account devices cancel", "ck account delete --cancel"] {
            assert_eq!(text.contains(command), own, "{text}");
        }
    }
}

/// A finished removal is one line for seven days. The service reports no end time, so the
/// planned time and the time in the newest notice's id count, whichever is later.
#[tokio::test]
async fn a_finished_removal_is_one_line_for_seven_days() {
    let planned = |days: u64| NOW - days * DAY - 2 * DAY;
    let held = removal(4, "Held", "cancelled", NOW - 60 * DAY);
    let skewed = removal(5, "Skewed", "removed", NOW - 60 * DAY);
    let inbox = Inbox {
        removals: vec![
            removal(1, "Six days", "removed", planned(6)),
            removal(2, "Seven days", "cancelled", planned(7)),
            removal(3, "Eight days", "removed", planned(8)),
            held.clone(),
            skewed.clone(),
        ],
        notices: vec![
            // Cancelled yesterday, after the service had held it back for weeks.
            told(1, &held, NOW - DAY),
            // An id from the future says nothing about the end.
            told(2, &skewed, NOW + DAY),
        ],
        ..Inbox::default()
    };
    let text = inbox.list(false, &[1]).await;
    for name in ["Six days", "Seven days", "Held"] {
        assert_eq!(lines_with(&text, name), 1, "{name}: {text}");
    }
    for name in ["Eight days", "Skewed"] {
        assert!(!text.contains(name), "{name}: {text}");
    }
    assert!(!text.contains("unless cancelled"), "{text}");
    assert!(!text.contains("removal-cancel"), "{text}");
    // One removal without a notice, and one with a notice, which counts by itself.
    assert!(
        text.ends_with(
            "\n3 older entries are not shown. To see them, run: ck account devices list --all\n"
        ),
        "{text}"
    );
}

/// A start and an end are one line. Both notices count as shown, in either order.
#[tokio::test]
async fn the_notices_of_one_request_are_one_line_with_its_end() {
    let joined = |state| request(1, "Kitchen laptop", state, NOW - DAY);
    let refused = |state| request(2, "Unknown laptop", state, NOW - DAY);
    let text = Inbox {
        notices: vec![
            told(1, &joined("pending"), NOW - DAY),
            told(2, &refused("cancelled"), NOW - DAY),
            told(3, &joined("active"), NOW - DAY),
            told(4, &refused("pending"), NOW - DAY),
        ],
        ..Inbox::default()
    }
    .list(false, &[1, 3, 2, 4])
    .await;
    assert_eq!(lines_with(&text, "Kitchen laptop"), 1, "{text}");
    assert_eq!(lines_with(&text, "Unknown laptop"), 1, "{text}");
    assert!(text.contains("\"Kitchen laptop\" joined your account."));
    assert!(text.contains("\"Unknown laptop\" to join your account was cancelled."));
}

/// The stand-in refuses an acknowledgement that no step expects.
#[tokio::test]
async fn a_left_out_notice_is_not_acknowledged_until_all_shows_it() {
    let old = |state| request(1, "Old laptop", state, NOW - 40 * DAY);
    let recent = request(2, "New laptop", "active", NOW - 20 * DAY);
    let inbox = Inbox {
        notices: vec![
            told(1, &old("pending"), NOW - 40 * DAY),
            told(2, &old("active"), NOW - 39 * DAY),
            told(3, &recent, NOW - 20 * DAY),
        ],
        ..Inbox::default()
    };
    let text = inbox.list(false, &[3]).await;
    assert!(!text.contains("Old laptop"), "{text}");
    assert!(text.contains("New laptop"), "{text}");
    assert_eq!(
        lines_with(&text, "2 older entries are not shown."),
        1,
        "{text}"
    );

    let text = inbox.list(true, &[1, 2, 3]).await;
    let asked = text.find("\"Old laptop\" asked to join").unwrap();
    let joined = text.find("\"Old laptop\" joined your account").unwrap();
    assert!(asked < joined, "{text}");
    assert!(!text.contains("not shown"), "{text}");
}

#[tokio::test]
async fn unreadable_notices_are_one_line_and_single_with_all() {
    let unknown =
        |n: u8| json!({"notice_id": id_at(NOW, n), "kind": format!("later-{n}"), "extra": true});
    let inbox = Inbox {
        notices: vec![unknown(1), unknown(2), unknown(3)],
        ..Inbox::default()
    };
    let text = inbox.list(false, &[]).await;
    assert_eq!(
        lines_with(
            &text,
            "3 notices can't be read by this version. Update CortexKit to read them."
        ),
        1,
        "{text}"
    );
    assert!(!text.contains("later-"), "{text}");
    let text = inbox.list(true, &[]).await;
    assert_eq!(
        lines_with(&text, "A notice this version cannot read (later-"),
        3,
        "{text}"
    );
}

#[tokio::test]
async fn an_unreadable_notice_keeps_its_place_among_all_notices() {
    let unknown =
        |n: u8| json!({"notice_id": id_at(NOW, n), "kind": format!("later-{n}"), "extra": true});
    let start = request(9, "Kitchen laptop", "pending", NOW - DAY);
    let end = request(9, "Kitchen laptop", "cancelled", NOW - DAY);
    let text = Inbox {
        notices: vec![
            unknown(1),
            told(2, &start, NOW - DAY),
            unknown(3),
            told(4, &end, NOW),
        ],
        ..Inbox::default()
    }
    .list(true, &[2, 4])
    .await;
    let (_, notices) = text.split_once("\nAll notices, oldest first:\n").unwrap();
    let lines: Vec<_> = notices.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    for (line, part) in
        lines
            .iter()
            .zip(["(later-1,", "asked to join", "(later-3,", "was cancelled"])
    {
        assert!(line.contains(part), "{text}");
    }
}

/// The whole page of an account that has seen many joins and removals.
#[tokio::test]
async fn the_page_of_a_busy_account_is_short_and_complete_with_all() {
    let hours = |n: u64| n * DAY / 24;
    let key = |id, label, days: u64, used: u64| {
        let mut key = live_key(id, label, Some(NOW - hours(used)));
        key["created_at_ms"] = json!(NOW - days * DAY);
        key
    };
    let waiting = request(1, "Kitchen laptop", "pending", NOW - hours(3));
    let leaving = removal(2, "Build server", "pending", NOW - hours(5));
    let sold = removal(3, "Old laptop", "removed", NOW - 4 * DAY);
    let kept = removal(4, "Studio PC", "cancelled", NOW - 5 * DAY);
    let mut notices = Vec::new();
    for (n, name, end) in [
        (1, "Travel laptop", "active"),
        (2, "Test machine 1", "active"),
        (3, "Test machine 2", "cancelled"),
        (4, "Test machine 3", "active"),
        (5, "Test machine 4", "cancelled"),
    ] {
        let at = NOW - (100 - u64::from(n) * 10) * DAY;
        let start = request(10 + n, name, "pending", at);
        let end = request(10 + n, name, end, at);
        notices.push(told(2 * n - 1, &start, at));
        notices.push(told(2 * n, &end, at + hours(1)));
    }
    let other = id_at(NOW, 77);
    let inbox = Inbox {
        requests: vec![waiting.clone()],
        removals: vec![sold, kept, leaving.clone()],
        notices,
        computers: vec![
            key(OTHER_KEY_ID, "Studio PC", 60, 30),
            key(&other, "Build server", 50, 9),
            key(KEY_ID, "Office Mac", 90, 0),
        ],
        ..Inbox::default()
    };
    let computers = |id: &str, name: &str, own: &str, days: u64, used: u64| {
        format!(
            "  {name} ({id}){own} — added {}; last used {}\n",
            local_time(NOW - days * DAY),
            local_time(NOW - hours(used))
        )
    };
    let top = format!(
        r#"Computers in your account:
{}{}{}
Waiting or in progress:
  A computer wants to join your account. It calls itself "Kitchen laptop".
    System: macOS. Sign-in: GitHub. Requested on {}.
    It joins by itself at {} unless cancelled.
    If you know it, run this and type the code from its screen: ck account devices approve {}
    If you don't know it, cancel it: ck account devices cancel {}

  The computer "Build server" is going to be removed from your account.
    Requested on {}.
    It loses access at {} unless cancelled.
    To keep it, run: ck account devices removal-cancel {}
"#,
        computers(KEY_ID, "Office Mac", " (this computer)", 90, 0),
        computers(OTHER_KEY_ID, "Studio PC", "", 60, 30),
        computers(&other, "Build server", "", 50, 9),
        local_time(NOW - hours(3)),
        local_moment(NOW - hours(3) + 2 * DAY),
        waiting["enrollment_id"].as_str().unwrap(),
        waiting["enrollment_id"].as_str().unwrap(),
        local_time(NOW - hours(5)),
        local_moment(NOW - hours(5) + 2 * DAY),
        leaving["removal_id"].as_str().unwrap(),
    );
    let removals = format!(
        "  The computer \"Old laptop\" was removed. Requested on {}.\n  The removal of the computer \"Studio PC\" was cancelled. Requested on {}.\n",
        local_time(NOW - 4 * DAY),
        local_time(NOW - 5 * DAY)
    );
    let short = inbox.list(false, &[]).await;
    println!("{short}");
    assert_eq!(
        short,
        format!(
            "{top}\nRecent changes:\n{removals}\n10 older entries are not shown. To see them, run: ck account devices list --all\n"
        )
    );

    let all = inbox.list(true, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]).await;
    println!("{all}");
    let (start, notices) = all.split_once("\nAll notices, oldest first:\n").unwrap();
    assert_eq!(start, format!("{top}\nFinished removals:\n{removals}"));
    assert_eq!(notices.lines().count(), 10, "{all}");
}
