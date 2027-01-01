//! `ck account devices leave` for a computer that was added with a code: while the device can still
//! say yes, while the computer waits for its time, in the middle of the join, and after it.

use super::*;
use std::io::Write;

const LEAVE: [&str; 3] = ["devices", "leave", "--json"];
const DELETE: &str = "DELETE /v1/adds/:id";
const REMOVAL: &str = "POST /v1/machine/removals/self/challenge";
const ADDED: &[&str] = &["add", "taken", "added", "done"];

fn done() -> Value {
    json!({"event": "done", "left": ACCOUNT})
}

fn confirm() -> Value {
    json!({"event": "confirm"})
}

fn waiting() -> Setup {
    let setup = Setup::new(vec![from_another_network(), second()]);
    setup.new_computer().is(ADDED, 0);
    setup
}

fn undecided() -> Plan {
    Plan {
        then: Then::NeverApproves,
        ..plan()
    }
}

/// Once the time has come, nothing brings this computer in any more.
#[track_caller]
fn stays_out(setup: &Setup) {
    setup.service.with(|service| service.time_has_come());
    let finished = setup.finish();
    assert!(
        finished == json!({"state": "none"}) || finished == json!({"state": "cancelled"}),
        "{finished}"
    );
    assert!(!setup.has_joined() && !setup.has_run());
    assert_eq!(setup.service.count("POST /v1/device/pair/challenge"), 0);
}

fn in_a_terminal(setup: &Setup, answer: &str) -> Ran {
    let mut child = setup
        .command(&["devices", "leave"])
        .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(answer.as_bytes());
    let output = finished(child);
    Ran {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

#[test]
fn a_waiting_computer_leaves_after_one_check() {
    let setup = waiting();
    let ran = setup.run(&LEAVE);
    assert_eq!(ran.lines(), [confirm(), done()], "{}", ran.stderr);
    assert_eq!(ran.code, Some(0));
    assert_eq!(setup.count("leave"), 1);
    assert!(setup.service.with(|service| service.is_withdrawn(0)));
    assert_eq!(setup.told_the_end(), 1);
    assert!(setup.keeps_nothing());
    assert_eq!(setup.finish(), json!({"state": "none"}));
    stays_out(&setup);
    setup.new_computer().is(ADDED, 0);

    let setup = waiting();
    let ran = in_a_terminal(&setup, "");
    assert!(ran
        .stdout
        .starts_with(&format!("This computer waits until it can be used in account {ACCOUNT}. This takes that back.\nConnected Devices now asks you")));
    assert!(ran.stdout.contains("This computer is out of your account."));
    stays_out(&setup);
}

#[test]
fn a_computer_that_the_device_can_still_allow_leaves_the_same_way() {
    let setup = Setup::new(vec![undecided(), second()]);
    setup.is_interrupted();
    assert_eq!(setup.run(&LEAVE).lines(), [confirm(), done()]);
    assert!(setup.service.with(|service| service.is_withdrawn(0)));
    assert_eq!(setup.told_the_end(), 1);
    assert!(setup.keeps_nothing());
    setup
        .service
        .with(|service| service.change_what_follows(Then::Approves(0)));
    stays_out(&setup);
    setup.new_computer().is(ADDED, 0);
}

#[test]
fn an_older_sign_in_stays_and_is_named_only_without_a_code() {
    let setup = Setup::new(vec![undecided()]);
    setup.has_signed_in("pending");
    let file = setup.state("enrollment.json");
    let sign_in = fs::read(&file).unwrap();
    setup.is_interrupted();
    assert_eq!(setup.run(&LEAVE).lines(), [confirm(), done()]);
    assert_eq!(fs::read(&file).unwrap(), sign_in);
    assert_eq!(setup.count("cancel"), 0);

    let ran = setup.run(&LEAVE);
    ran.is(&["refused"], 3);
    assert_eq!(ran.refused()["code"], "already_waiting");
    assert_eq!(fs::read(&file).unwrap(), sign_in);
}

/// Everybody who could go on with the run withdraws it instead, whoever comes first.
#[test]
fn a_leave_without_an_answer_is_finished_by_whoever_comes_next() {
    for next in ["leave", "finish", "new"] {
        let setup = waiting();
        // The time comes meanwhile, so the credentials for the join are there.
        setup.service.with(|service| {
            service.lost = vec![DELETE; 3];
            service.time_has_come();
        });
        let ran = setup.run(&LEAVE);
        ran.is(&["confirm", "refused"], 1);
        assert_eq!(ran.refused()["code"], "leave_incomplete");
        assert!(setup.has_run());
        let status = setup.run(&["status", "--json"]).stdout;
        let status: Value = serde_json::from_str(&status).unwrap();
        assert_eq!(
            status["joining"],
            json!({"state": "cancelled", "account_id": ACCOUNT})
        );
        let text = setup.run(&["status"]).stdout;
        assert!(text.contains("isn't out of your account yet"), "{text}");
        assert!(text.contains("`ck account devices leave` again"), "{text}");
        let accept = setup.run(&ACCEPT);
        assert_eq!(accept.refused()["code"], "not_in_account");

        // As long as nobody answers, nobody joins either.
        setup.service.with(|service| service.lost = vec![DELETE; 3]);
        assert_eq!(setup.finish(), json!({"state": "unreachable"}));
        assert!(setup.has_run() && !setup.has_joined());
        assert_eq!(setup.told_the_end(), 0);

        match next {
            "leave" => assert_eq!(setup.run(&LEAVE).lines(), [done()], "without a question"),
            "finish" => {
                assert_eq!(setup.finish(), json!({"state": "cancelled"}));
                // The person tries again, too, and hears that it worked.
                assert_eq!(setup.run(&LEAVE).lines(), [done()]);
            }
            _ => setup.new_computer().is(ADDED, 0),
        }
        assert_eq!(setup.count("leave"), 1, "asked once: {next}");
        assert_eq!(setup.told_the_end(), 1);
        assert!(setup.service.with(|service| service.is_withdrawn(0)));
        if next != "new" {
            stays_out(&setup);
            let over = setup.run(&LEAVE);
            assert_eq!(over.refused()["code"], "not_in_account");
        }
    }
}

/// Connected Devices asks nobody if it has no approval to drop.
#[test]
fn without_an_approval_in_connected_devices_the_question_comes_here() {
    let says = || waiting().with("leave", json!("not_in_account"));
    let setup = says();
    assert_eq!(setup.run(&LEAVE).lines(), [confirm(), done()]);
    stays_out(&setup);

    let setup = says();
    let no = in_a_terminal(&setup, "n\n");
    assert!(no
        .stdout
        .ends_with("Take this computer out of your account? [y/N] "));
    assert_eq!(no.code, Some(3));
    assert!(no.stderr.contains("It wasn't confirmed."), "{}", no.stderr);
    assert!(setup.has_run());
    assert_eq!(setup.service.count(DELETE), 0);
    let yes = in_a_terminal(&setup, "y\n");
    assert_eq!(yes.code, Some(0), "{}", yes.stderr);
    stays_out(&setup);
}

#[test]
fn without_a_yes_the_computer_still_joins() {
    for (says, code, exit) in [
        ("not_confirmed", "not_confirmed", 3),
        ("not_running", "connected_devices_unavailable", 4),
        ("too_many_tries", "connected_devices_unavailable", 4),
        ("lost_before", "connected_devices_unavailable", 4),
    ] {
        let setup = waiting().with("leave", json!(says));
        let ran = setup.run(&LEAVE);
        ran.is(&["confirm", "refused"], exit);
        assert_eq!(ran.refused()["code"], code);
        let waits = ran.refused()["message"]
            .as_str()
            .unwrap()
            .starts_with("There were too many tries");
        assert_eq!(waits, says == "too_many_tries");
        let seconds = if waits { json!(421) } else { json!(null) };
        assert_eq!(ran.refused()["retry_after_s"], seconds);
        assert_eq!(setup.service.count(DELETE), 0);
        setup.service.with(|service| service.time_has_come());
        assert_eq!(setup.finish()["state"], "finished");
    }
    // Here only the answer to the yes got lost.
    let setup = waiting().with("leave", json!("lost"));
    assert_eq!(setup.run(&LEAVE).lines(), [confirm(), done()]);
    stays_out(&setup);
}

#[test]
fn leaving_and_the_other_runs_keep_out_of_each_others_way() {
    let setup = nobody_scans();
    let running = setup.start();
    running.expect("add");
    let ran = setup.run(&LEAVE);
    ran.is(&["refused"], 1);
    assert_eq!(ran.refused()["code"], "enrollment_busy");
    assert_eq!(setup.count("leave"), 0, "nobody is asked");
    running.kill();

    let setup = waiting().with("leave", json!("hang"));
    let saved = fs::read(setup.state("enrollment.json")).unwrap();
    let running = Running::start(setup.command(&LEAVE).stdin(Stdio::null()));
    running.expect("confirm");
    wait_until("the question", || setup.dir.path().join("hangs").exists());
    setup.service.with(|service| service.time_has_come());
    assert_eq!(setup.finish(), json!({"state": "busy"}));
    assert_eq!(fs::read(setup.state("enrollment.json")).unwrap(), saved);
    running.kill();
    // Nobody has said yes, so the vault finishes it with its next try.
    assert_eq!(setup.finish()["state"], "finished");
}

/// The account has let the computer in, but its key isn't here yet.
#[test]
fn a_join_that_broke_off_is_finished_before_the_computer_leaves() {
    let setup = waiting();
    setup.service.with(|service| {
        service.time_has_come();
        service.lost = vec!["POST /v1/machine/enrollments/:id/collect"];
        // The stand-in has no removals, so the key counts as gone once it is asked for.
        let revoked = (401, json!({"error": "machine_revoked"}));
        service.refusals.insert(REMOVAL, vec![revoked]);
    });
    assert_eq!(setup.finish(), json!({"state": "unfinished"}));
    assert!(setup.has_run());
    let ran = setup.run(&LEAVE);
    assert_eq!(ran.lines(), [confirm(), done()], "{}", ran.stderr);
    assert_eq!(setup.service.count(REMOVAL), 1, "with the key it leaves");
    assert!(setup.keeps_nothing());
    assert_eq!(setup.finish(), json!({"state": "none"}));
    assert!(!setup.state("enrollment.json").exists());
}

#[test]
fn after_leaving_the_old_page_does_not_come_back() {
    let mut setup = Setup::new(vec![plan(), second()]);
    setup.new_computer().is(ADDED, 0);
    assert!(setup.state("new-computer.json").exists());
    setup.service.with(|service| service.key_of = None);
    assert_eq!(setup.run(&LEAVE).lines(), [confirm(), done()]);
    assert!(setup.keeps_nothing());
    setup.set("machine_key_id", json!("signing:ck-account-machine:2"));
    setup.new_computer().is(ADDED, 0);
}

/// The code was only for the connections of a computer that is in the account.
#[test]
fn a_code_for_the_connections_ends_with_the_computer() {
    let setup = Setup::new(vec![plan()]);
    setup.is_in(ACCOUNT);
    setup.service.with(|service| {
        service.hangs = Some(Box::new(|route, request| {
            route == "POST /v1/adds/:id/messages" && request.body()["n"] == 4
        }));
    });
    let running = setup.start();
    running.expect_all(&["add", "taken"]);
    wait_until("the last message", || {
        setup.service.count("POST /v1/adds/:id/messages") == 2
    });
    running.kill();
    assert!(setup.has_run());
    setup.service.with(|service| {
        service.hangs = None;
        service.key_of = None;
        service.lost = vec![DELETE; 3];
    });
    let ran = setup.run(&LEAVE);
    ran.is(&["confirm", "refused"], 1);
    assert_eq!(ran.refused()["code"], "leave_incomplete");
    assert_eq!(setup.run(&LEAVE).lines(), [done()], "without a question");
    assert!(setup.service.with(|service| service.is_withdrawn(0)));
    assert!(setup.keeps_nothing());
    assert_eq!(setup.finish(), json!({"state": "none"}));
}
