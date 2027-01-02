//! One test for each rule that only counts when something goes wrong at the same time. Each one also
//! shows the ordinary case, so that it can't pass because nothing happened.

use super::*;

const DELETE: &str = "DELETE /v1/adds/:id";
const READ: &str = "GET /v1/adds/:id";

/// Connected Devices would forget an approval that the service still has.
#[test]
fn an_unconfirmed_withdrawal_of_a_saved_run_ends_nothing() {
    let other = Plan {
        account: OTHER_ACCOUNT.into(),
        ..plan()
    };
    let setup = Setup::new(vec![other]);
    // The service is out of order and still has the approval.
    setup.service.with(|service| {
        let answers = vec![(503, json!({})); 3];
        service.refusals.insert(DELETE, answers);
    });
    let ran = setup.new_computer();
    ran.is(&["add", "taken", "refused"], 3);
    assert_eq!(ran.refused()["code"], "account_mismatch");
    assert_eq!(setup.service.count(DELETE), 3);
    assert_eq!(setup.told_the_end(), 0);
    assert!(setup.has_run(), "the next run withdraws it");

    let ran = setup.new_computer();
    ran.is(&["resumed", "refused"], 3);
    assert_eq!(ran.refused()["code"], "account_mismatch");
    assert_eq!(setup.told_the_end(), 1);
    assert!(setup.keeps_nothing());
}

#[test]
fn an_unconfirmed_withdrawal_of_a_code_ends_nothing() {
    for confirmed in [false, true] {
        let setup = Setup::new(vec![plan(), second()]).with("lost_approval", json!(true));
        if !confirmed {
            setup.service.with(|service| service.lost = vec![DELETE; 3]);
        }
        let ran = setup.new_computer();
        assert_eq!(setup.told_the_end(), usize::from(confirmed));
        if confirmed {
            ran.is(&["add", "taken", "add", "taken", "added", "done"], 0);
        } else {
            // Connected Devices keeps the approval and so makes no new code.
            ran.is(&["add", "taken", "refused"], 3);
            assert_eq!(setup.service.count(DELETE), 3);
        }
    }
}

/// A program that is ended while Connected Devices stores the approval leaves it there, unless the
/// service confirms the withdrawal.
#[cfg(unix)]
#[test]
fn an_unconfirmed_withdrawal_at_the_end_of_the_program_ends_nothing() {
    for confirmed in [false, true] {
        let setup = Setup::new(vec![plan()]).with("hang_at_approval", json!(true));
        if !confirmed {
            setup.service.with(|service| service.lost = vec![DELETE; 3]);
        }
        let mut running = setup.start();
        running.expect_all(&["add", "taken"]);
        wait_until("the approval", || setup.dir.path().join("hangs").exists());
        assert_eq!(signal(&mut running, libc::SIGTERM), Some(libc::SIGTERM));
        assert_eq!(setup.count("new-stop"), 1);
        assert_eq!(setup.told_the_end(), usize::from(confirmed));
    }
}

#[test]
fn a_code_that_a_device_takes_just_before_its_end_stays() {
    for taken in [true, false] {
        let nobody = Plan {
            scan: Scan::Nobody,
            ..plan()
        };
        let setup = Setup::new(vec![nobody, second()]);
        setup
            .service
            .with(|service| service.scanned_at_renewal = taken);
        let ran = setup.new_computer();
        if taken {
            ran.is(&["add", "taken", "added", "done"], 0);
        } else {
            ran.is(&["add", "add", "taken", "added", "done"], 0);
        }
        setup.service.with(|service| {
            assert_eq!(service.adds.len(), 2, "the new request was made");
            assert_eq!(service.is_withdrawn(0), !taken);
            assert_eq!(service.is_withdrawn(1), taken);
        });
    }
}

#[test]
fn nobody_is_shown_as_connected_before_continue() {
    let connected = |ran: &Ran, event: &str| -> Vec<bool> {
        let lines = ran.lines();
        let line = lines.iter().find(|line| line["event"] == event).unwrap();
        let others = line["works_with"].as_array().unwrap();
        others
            .iter()
            .map(|other| other["connected"].as_bool().unwrap())
            .collect()
    };
    let setup = Setup::new(vec![plan()]).with("connected_early", json!(true));
    let ran = setup.new_computer();
    assert_eq!(connected(&ran, "added"), [false, false]);
    assert_eq!(connected(&ran, "done"), [false, false]);
    // Without the page's file, the names come from what Connected Devices says now.
    fs::remove_file(setup.state("new-computer.json")).unwrap();
    let ran = setup.new_computer();
    ran.is(&["resumed", "added", "done"], 0);
    assert_eq!(connected(&ran, "done"), [false, false]);
    assert_eq!(connected(&setup.run(&ACCEPT), "done"), [true, true]);
}

#[test]
fn a_code_for_the_connections_counts_only_for_the_own_account() {
    for (own, same) in [(OTHER_ACCOUNT, false), (ACCOUNT, true)] {
        let setup = Setup::new(vec![plan()]);
        setup.is_in(own);
        let ran = setup.new_computer();
        assert_eq!(ran.lines()[0]["connect_only"], true);
        // The last message would let the device finish.
        let sent = setup.service.count("POST /v1/adds/:id/messages");
        if same {
            ran.is(&["add", "taken", "added", "done"], 0);
            assert_eq!(sent, 2);
        } else {
            ran.is(&["add", "taken", "refused"], 3);
            assert_eq!(ran.refused()["code"], "account_mismatch");
            assert_eq!(sent, 1);
            assert!(setup.service.with(|service| service.is_withdrawn(0)));
            assert!(setup.keeps_nothing());
        }
    }
}

/// The service finds the request by these four digits, so others would lead to a stranger's.
#[test]
fn digits_that_lead_to_another_request_are_not_shown() {
    for (digits, fits) in [("902283025519", false), ("471183025519", true)] {
        let screen = json!({"4711": {"digits": digits, "qr": qr("4711", "SAMPLE")}});
        let setup = Setup::new(vec![plan()]).with("screen", screen);
        let ran = setup.new_computer();
        if fits {
            ran.is(&["add", "taken", "added", "done"], 0);
        } else {
            ran.is(&["refused"], 1);
            assert_eq!(ran.refused()["code"], "connected_devices_invalid");
            assert!(!ran.stdout.contains(digits));
        }
    }
}

/// A service that doesn't know the route says nothing about the request.
#[test]
fn only_the_404_of_a_request_means_that_it_is_gone() {
    for (code, gone) in [("not_found", false), ("add_not_found", true)] {
        let waiting = || {
            let setup = Setup::new(vec![from_another_network()]);
            setup
                .new_computer()
                .is(&["add", "taken", "added", "done"], 0);
            setup
        };
        let answers = |setup: &Setup, route: &'static str| {
            setup.service.with(|service| {
                let answer = (404, json!({"error": code}));
                service.refusals.insert(route, vec![answer]);
            });
        };
        let setup = waiting();
        answers(&setup, READ);
        let state = setup.finish()["state"].clone();
        assert_eq!(state, if gone { "cancelled" } else { "failed" });
        assert_eq!(setup.told_the_end(), usize::from(gone));
        assert_eq!(setup.has_run(), !gone);

        // The same for the answer to a withdrawal.
        let setup = waiting();
        answers(&setup, DELETE);
        let ran = setup.run(&["devices", "leave", "--json"]);
        ran.is(
            &["confirm", if gone { "done" } else { "refused" }],
            i32::from(!gone),
        );
        assert_eq!(setup.told_the_end(), usize::from(gone));
        assert_eq!(setup.has_run(), !gone);
    }
}

/// The run that has the lock is working with these files.
#[test]
fn continue_that_comes_too_late_takes_no_files_from_another_run() {
    for joined in [false, true] {
        let mut setup = Setup::new(vec![if joined {
            plan()
        } else {
            from_another_network()
        }]);
        setup
            .new_computer()
            .is(&["add", "taken", "added", "done"], 0);
        let file = setup.state(if joined {
            "new-computer.json"
        } else {
            "enrollment.json"
        });
        let saved = fs::read(&file).unwrap();
        setup.set("over", json!(true));
        let lock = enrollment_state::TransitionLock::acquire(&setup.state("enrollment.json"));
        let lock = lock.unwrap();
        let ran = setup.run(&ACCEPT);
        assert_eq!(ran.refused()["code"], "not_in_account");
        assert_eq!(fs::read(&file).unwrap(), saved);
        drop(lock);
        let ran = setup.run(&ACCEPT);
        assert_eq!(ran.refused()["code"], "not_in_account");
        assert!(setup.keeps_nothing());
    }
}

/// "Didn't answer" would send the person away to wait, although the vault has said no, or a part
/// of CortexKit is missing.
#[test]
fn a_refusal_of_the_vault_is_not_called_silence() {
    const SILENCE: &str = "didn't answer";
    for verb in ["mint-signing-key", "grant"] {
        for (exit, code, ends_with, says) in [
            (7, "not_confirmed", 3, "nobody confirmed on this computer"),
            (8, "vault_error", 1, "couldn't ask you to verify it's you"),
            (1, "vault_error", 1, "ck auth status"),
        ] {
            let setup = Setup::new(vec![]).with("vault_refuses", json!({ verb: exit }));
            let ran = setup.new_computer();
            ran.is(&["refused"], ends_with);
            let refused = ran.refused();
            assert_eq!(refused["code"], code, "{verb} {exit}");
            let message = refused["message"].as_str().unwrap();
            assert!(message.contains(says), "{message}");
            assert!(!message.contains(SILENCE), "{message}");
            assert!(setup.keeps_nothing());
        }
    }

    let setup = Setup::new(vec![]);
    let refusal = |command: &mut Command| {
        let output = command.stdin(Stdio::null()).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let line: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(line["code"], "vault_error");
        line["message"].as_str().unwrap().to_owned()
    };
    let missing = refusal(setup.command(&NEW).env_remove("CK_AUTH_BIN"));
    assert!(missing.contains("Run its Setup again"), "{missing}");
    let silent = refusal(
        setup
            .command(&NEW)
            .env("CK_AUTH_BIN", setup.dir.path().join("absent")),
    );
    assert!(silent.contains(SILENCE), "{silent}");
}
