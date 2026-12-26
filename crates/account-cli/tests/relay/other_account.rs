//! A computer that signed in to another account still has the record of the connection that it made
//! in the old one. The account that it is in now can't end that connection and can't tell
//! whether it still works.

use super::{connect_json_stream as cli, *};
use cortexkit_account_cli::relay::OldConnection;

const EARLIER_KEY: &str = "01K71WT4QS7GK80XZ01RZ0AADD";
const WARNING: &str = "An old GitHub connection of this computer may still work in another CortexKit account. To end it, look for this computer with `ck account devices list` on a computer of that account, and remove it there.";

fn not_found(id: &str) -> Step {
    step(
        "DELETE",
        &format!("/credentials/{id}"),
        404,
        json!({"error": "not_found"}),
    )
}

/// The account's list of computers. The earlier key, if it is there, belongs to a removed one.
fn account_keys(h: &Harness, ids: &[&str]) {
    let keys: Vec<Value> = ids
        .iter()
        .map(|id| {
            json!({"key_id": id, "public_key": "", "fingerprint": "", "label": "Computer",
                "created_at_ms": 1, "last_used_at_ms": null,
                "revoked_at_ms": (*id == EARLIER_KEY).then_some(2)})
        })
        .collect();
    fs::write(
        h.dir.path().join("account-keys.json"),
        json!({"keys": keys}).to_string(),
    )
    .unwrap();
}

/// This computer made OLD with its earlier key, and ID with the present one.
fn both_recorded(h: &Harness) {
    h.write_journal(&json!({"sources": {"github": {
        "current": ID, "ids": [OLD, ID],
        "parent_key_ids": {OLD: EARLIER_KEY, ID: support::MACHINE_ID},
    }}}));
}

fn rotate() -> ConnectOptions {
    ConnectOptions {
        rotate: true,
        ..ConnectOptions::default()
    }
}

#[tokio::test]
async fn disconnect_finishes_here_and_names_a_connection_that_another_account_may_have() {
    for (keys, expected) in [
        (
            &[support::MACHINE_ID][..],
            Some(OldConnection::InAnotherAccount),
        ),
        // The same account, which this computer left and joined again. The credential ended with
        // its key.
        (&[support::MACHINE_ID, EARLIER_KEY][..], None),
    ] {
        let mut h = Harness::new(vec![
            step("GET", "/status", 200, status(&[ID], true, false)),
            not_found(OLD),
            revoke(ID),
        ]);
        both_recorded(&h);
        account_keys(&h, keys);
        h.vault(true, true, false);
        let outcome = h.relay().disconnect("github", |_| {}).await.unwrap();
        assert_eq!(outcome.old_connection, expected);
        assert!(h.log().contains("auth revoke-grant"));
        assert!(h.log().contains("auth remove"));
        assert!(h.state()["sources"]["github"].is_null());
        h.finish();
    }
}

#[tokio::test]
async fn connect_finishes_here_and_names_a_connection_that_another_account_may_have() {
    for (keys, expected) in [
        (
            &[support::MACHINE_ID][..],
            Some(OldConnection::InAnotherAccount),
        ),
        (&[support::MACHINE_ID, EARLIER_KEY][..], None),
    ] {
        let mut h = Harness::new(vec![
            step("GET", "/status", 200, status(&[], true, false)),
            mint(),
            not_found(OLD).requires_current(ID),
        ]);
        h.record_parent(OLD, EARLIER_KEY);
        account_keys(&h, keys);
        let outcome = h
            .relay()
            .connect("github", ConnectOptions::default(), |_| {})
            .await
            .unwrap();
        assert!(matches!(outcome.state, ConnectionState::Connected));
        assert_eq!(outcome.old_connection, expected);
        assert!(h.log().contains("auth grant"));
        let record = &h.state()["sources"]["github"];
        assert_eq!(record["current"], ID);
        assert_eq!(record["ids"], json!([ID]));
        assert_eq!(record["parent_key_ids"], json!({ID: support::MACHINE_ID}));
        h.finish();
    }
}

/// A later run can still settle it, so the record stays and nothing is called done.
#[tokio::test]
async fn a_list_that_settles_nothing_keeps_the_record() {
    // No list at all, and one that doesn't even name the key in use.
    for keys in [None, Some(&[EARLIER_KEY][..]), Some(&[][..])] {
        for disconnect in [true, false] {
            let mut h = Harness::new(if disconnect {
                vec![
                    step("GET", "/status", 200, status(&[], true, false)),
                    not_found(OLD),
                ]
            } else {
                vec![
                    step("GET", "/status", 200, status(&[], true, false)),
                    mint(),
                    not_found(OLD),
                ]
            });
            h.record_parent(OLD, EARLIER_KEY);
            if let Some(keys) = keys {
                account_keys(&h, keys);
            }
            h.vault(true, true, false);
            let error = if disconnect {
                h.relay().disconnect("github", |_| {}).await.unwrap_err()
            } else {
                let connected = h.relay().connect("github", rotate(), |_| {}).await;
                connected.unwrap_err()
            };
            assert!(error.to_string().contains(OLD), "{error}");
            assert!(matches!(error, Error::Refused { reason, .. }
                if reason == "credential_unconfirmed"));
            let record = &h.state()["sources"]["github"];
            assert!(record["ids"].as_array().unwrap().contains(&json!(OLD)));
            assert_eq!(record["parent_key_ids"][OLD], EARLIER_KEY);
            assert!(!h.log().contains("auth remove"));
            h.finish();
        }
    }
}

/// The person hears of the old connection only in a run that finishes, so a run that fails
/// later keeps the record.
#[tokio::test]
async fn a_run_that_fails_keeps_the_record_that_it_said_nothing_about() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], true, false)),
        not_found(OLD),
        step(
            "DELETE",
            &format!("/credentials/{ID}"),
            503,
            json!({"error": "account_unavailable"}),
        ),
    ]);
    both_recorded(&h);
    account_keys(&h, &[support::MACHINE_ID]);
    h.vault(true, true, false);
    h.relay().disconnect("github", |_| {}).await.unwrap_err();
    assert_eq!(h.state()["sources"]["github"]["ids"], json!([OLD, ID]));
    h.finish();
}

#[test]
fn the_person_reads_the_warning_last_and_apps_get_one_word() {
    for (verb, json) in [
        ("connect", false),
        ("connect", true),
        ("disconnect", false),
        ("disconnect", true),
    ] {
        let mut steps = vec![step("GET", "/status", 200, status(&[], true, false))];
        if verb == "connect" {
            steps.push(mint());
        }
        steps.push(not_found(OLD));
        let mut h = Harness::new(steps);
        account_keys(&h, &[support::MACHINE_ID]);
        let state_home = cli::cli_state_home(&h, true);
        write_journal(
            &state_home.join("cortexkit/account"),
            &json!({"sources": {"github": {"current": OLD, "ids": [OLD],
                "parent_key_ids": {OLD: EARLIER_KEY}}}}),
        );
        let extra: &[&str] = if json { &["--json"] } else { &[] };
        let run = cli::run_text(cli::relay_command(&h, &state_home, verb, "github", extra));
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        if json {
            let last: Value = serde_json::from_str(run.stdout.lines().last().unwrap()).unwrap();
            let object = if verb == "connect" {
                &last
            } else {
                &last["outcome"]
            };
            assert_eq!(object["old_connection"], "in_another_account", "{last}");
        } else {
            assert_eq!(run.stdout.lines().last(), Some(WARNING), "{}", run.stdout);
        }
        h.finish();
    }
}
