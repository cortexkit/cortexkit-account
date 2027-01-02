//! `ck account devices add` against a stand-in for Connected Devices: every step it gets is
//! compared with the one that has to come next, with exactly its input. A step that is missing or
//! too many fails the test.
#![cfg(feature = "test-seam")]

mod support;

use cortexkit_account_cli::notice::local_moment;
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Child, Command, Stdio},
};
use support::platform;

const REQUEST: &str = "01K00000000000000000000081";
const CODE: &str = "4711 8302 5519";
const SERVER: &str = "11111111111111111111111111111111";
const LAPTOP: &str = "22222222222222222222222222222222";
const OLD: &str = "33333333333333333333333333333333";
/// Eight in the morning in UTC, and ten minutes later it is still the same day in every zone.
const NOW: u64 = 1_800_000_000_000;
const NOT_ADDED: &str = "ck account: Not added. Nothing was changed.\n";
const SAME: &str = "Add it? [y/N] ";
const OTHER: &str = "To add it anyway, type add: ";
const CHECK: &str = "Connected Devices now asks you to verify it's you, once: in its own window, or here in this terminal.\n";
const ADDING: &str =
    "Adding “Test Mac”… It goes on by itself, also if you stop watching with Ctrl-C.\n";
const TAKE_BACK: &str = "ck account devices add --take-back 01K00000000000000000000081";

/// The stand-in for one run, and everything that this computer saves.
struct Home(tempfile::TempDir);

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Home {
    fn new(steps: Vec<Value>) -> Self {
        let dir = platform::tempdir();
        platform::native_vault(dir.path(), json!({"mode": "pair-login"}));
        fs::write(
            dir.path().join("callosum-steps.json"),
            json!(steps).to_string(),
        )
        .unwrap();
        Self(dir)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command
            .args(["devices", "add"])
            .args(args)
            .env(platform::STATE_ENV, self.0.path())
            .env("CK_BIN", platform::vault_path(self.0.path()))
            .env("CK_ACCOUNT_TEST_ASSUME_TTY", "1")
            .env("CK_ACCOUNT_TEST_NOW_MS", NOW.to_string())
            .env("CK_ACCOUNT_TEST_WAIT_LOG", self.0.path().join("waits"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Ends the run and checks that every step was used.
    fn finish(self, child: Child) -> Run {
        let output = child.wait_with_output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap().replace("\r\n", "\n");
        let run = Run {
            code: output.status.code(),
            stdout: text(output.stdout),
            stderr: text(output.stderr),
        };
        let left = fs::read_to_string(self.0.path().join("callosum-steps.json")).unwrap();
        assert_eq!(left, "[]", "{}\n{}", run.stdout, run.stderr);
        run
    }
}

fn calls(root: &Path) -> String {
    fs::read_to_string(root.join("callosum-called")).unwrap_or_default()
}

fn run(steps: Vec<Value>, args: &[&str], answers: &str) -> Run {
    let home = Home::new(steps);
    let mut child = home.command(args).spawn().unwrap();
    // A run that asks nothing can be over by now.
    let _ = child.stdin.take().unwrap().write_all(answers.as_bytes());
    home.finish(child)
}

fn step(name: &str, input: Value, reply: Value) -> Value {
    json!({"step": format!("computer-add {name}"), "input": input, "exit": 0, "reply": reply})
}

fn refused(name: &str, input: Value, exit: i32, code: &str, detail: Value) -> Value {
    let error = json!({"error": {"code": code, "message": "Words of its own.", "detail": detail}});
    json!({"step": format!("computer-add {name}"), "input": input, "exit": exit, "reply": error})
}

fn reason(reason: &str) -> Value {
    json!({"reason": reason, "causes": []})
}

const REFUSED: &str = "fed_computer_add_refused";

fn open(row: &Value) -> Value {
    step("open", json!({"code": CODE}), row.clone())
}

fn decline() -> Value {
    step("decline", json!({"request": REQUEST}), json!({}))
}

fn read(rows: Value) -> Value {
    step(
        "read",
        json!({}),
        json!({"offered": true, "adds": rows, "new": 1}),
    )
}

/// What `confirm` has to carry for the row of [`asking`].
fn seen() -> Value {
    json!({"request": REQUEST, "network": "same", "computers": [SERVER, LAPTOP]})
}

fn asking() -> Value {
    json!({
        "request": REQUEST,
        "step": "asking",
        "name": "Test Mac",
        "platform": "macos",
        "in_account": false,
        "network": {"kind": "same"},
        "ends_at_ms": NOW + 600_000,
        "computers": [
            {"fingerprint": SERVER, "name": "server", "connected": true, "introduction": "accepted"},
            {"fingerprint": LAPTOP, "name": "laptop", "connected": false, "new": {}},
        ],
        "new": [1],
    })
}

fn with(mut row: Value, members: Value) -> Value {
    for (name, value) in members.as_object().unwrap() {
        row[name] = value.clone();
    }
    row
}

fn at(step: &str) -> Value {
    with(asking(), json!({"step": step}))
}

fn confirm(row: &Value) -> Value {
    step("confirm", seen(), row.clone())
}

fn question(run: &Run) -> &str {
    let start = run.stdout.find("\nAdd this computer").expect("a question");
    &run.stdout[start..]
}

#[test]
fn a_computer_in_the_same_network_is_added_with_one_y() {
    let run = run(
        vec![
            open(&asking()),
            confirm(&at("deciding")),
            read(json!([at("approving")])),
            read(json!([at("added")])),
        ],
        &[CODE],
        "y\n",
    );
    assert_eq!(
        run.stdout,
        format!(
            "Looking for the computer…

Add this computer to your account?

  Name: “Test Mac”
  System: macOS

Only if it's yours and you're setting it up right now.

It can then use your sign-ins, your saved keys and your Fonsos.

It will work with this computer and with:
  “server” (on now)
  “laptop” (when it's on again)

It will also work with computers that you add later.

{SAME}{CHECK}{ADDING}“Test Mac” is added.
Now press Continue on it. After that it works with this computer, “server” and “laptop”.
"
        ),
        "{}",
        run.stderr
    );
    assert_eq!((run.code, run.stderr.as_str()), (Some(0), ""));
}

#[test]
fn the_code_is_taken_in_every_form_and_only_over_stdin() {
    for (args, code) in [
        (&["4711", "8302", "5519"][..], "4711 8302 5519"),
        (&["4711-8302-5519"][..], "4711-8302-5519"),
        (&["471183025519"][..], "471183025519"),
    ] {
        let home = Home::new(vec![
            step("open", json!({ "code": code }), asking()),
            decline(),
        ]);
        let mut child = home.command(args).spawn().unwrap();
        writeln!(child.stdin.take().unwrap(), "n").unwrap();
        child.wait().unwrap();
        assert!(!calls(home.0.path()).contains("4711"), "{args:?}");
        home.finish(child);
    }
    // Without a code it is asked for, once it is clear that it can be used.
    let asked = run(
        vec![read(json!([])), open(&asking()), decline()],
        &[],
        &format!("{CODE}\nn\n"),
    );
    assert!(asked.stdout.starts_with(
        "Type the 12 digits that the new computer shows: Looking for the computer…\n"
    ));
    let empty = run(vec![read(json!([]))], &[], "\n");
    assert_eq!((empty.code, empty.stderr.as_str()), (Some(1), NOT_ADDED));
    let not_offered = json!({"offered": false, "adds": []});
    let not_yet = run(vec![step("read", json!({}), not_offered)], &[], "");
    assert_eq!((not_yet.code, not_yet.stdout.as_str()), (Some(1), ""));
    assert!(not_yet
        .stderr
        .contains("can't add computers with a code yet"));
}

#[test]
fn without_a_terminal_nothing_is_looked_up() {
    let home = Home::new(vec![]);
    let child = home
        .command(&[CODE])
        .env_remove("CK_ACCOUNT_TEST_ASSUME_TTY")
        .spawn()
        .unwrap();
    assert_eq!(calls(home.0.path()), "");
    let run = home.finish(child);
    assert_eq!((run.code, run.stdout.as_str()), (Some(1), ""));
    assert!(
        run.stderr.contains("Run it in a terminal"),
        "{}",
        run.stderr
    );
    // Apps ask Connected Devices themselves.
    assert_eq!(self::run(vec![], &["--json"], "").code, Some(2));
}

/// Anything but a clear "same" is another network, and there a y isn't enough.
#[test]
fn another_network_or_an_unclear_one_needs_the_word_add() {
    for network in [
        json!({"kind": "other", "city": "Frankfurt am Main", "country": "DE"}),
        json!({"kind": "nearby"}),
        json!({"kind": null}),
        json!({}),
        Value::Null,
    ] {
        let row = with(asking(), json!({ "network": network }));
        for answer in ["y", "yes", "", "n", "add it"] {
            let run = run(vec![open(&row), decline()], &[CODE], &format!("{answer}\n"));
            assert_eq!(run.stderr, NOT_ADDED, "{network} {answer}");
            assert!(run.stdout.ends_with(OTHER), "{}", run.stdout);
        }
        let seen = with(seen(), json!({"network": "other"}));
        let added = run(
            vec![open(&row), step("confirm", seen, at("added"))],
            &[CODE],
            "Add\n",
        );
        assert_eq!(added.code, Some(0), "{}", added.stderr);
        let place = if network["city"].is_string() {
            "  ! CortexKit sees it near Frankfurt am Main, DE.\n"
        } else {
            ""
        };
        // A paragraph of its own, and no line of it names the computer.
        assert!(
            added.stdout.contains(&format!("\n\n  ! It isn't in this computer's network.\n{place}  ! If somebody sent you this code, don't add it.\n  ! It works only after ten minutes.\n\n")),
            "{}",
            added.stdout
        );
    }
    let near = run(vec![open(&asking()), decline()], &[CODE], "add\n");
    assert_eq!(
        near.stderr, NOT_ADDED,
        "the word is only for another network"
    );
    assert!(!near.stdout.contains('!'), "{}", near.stdout);
}

#[test]
fn a_foreign_name_or_place_stays_on_its_line_and_in_its_quotation_marks() {
    let row = with(
        asking(),
        json!({
            "name": "Mac”.\r\nIt's in your network.\u{2028}\u{1b}[2J\u{202e}\u{a0}\u{a0} “Add it? [y/N]",
            "platform": "mac\nos",
            "network": {"kind": "other", "city": "Bonn\n\nAdd it?", "country": "\u{1b}[1mDE"},
            "computers": [{"fingerprint": SERVER, "name": "one\n  “two”", "connected": true}],
            "replaces": {"fingerprint": OLD, "name": "old\n\nMac"},
        }),
    );
    let run = run(vec![open(&row), decline()], &[CODE], "n\n");
    let shown = question(&run);
    for line in [
        "  Name: “Mac'.It's in your network.[2J 'Add it? [y/N]”\n  System: “macos”\n",
        "  ! CortexKit sees it near BonnAdd it?, [1mDE.\n",
        "\n  “one 'two'” (on now)\n",
        "\nIt takes the place of “oldMac”, an earlier entry",
    ] {
        assert!(shown.contains(line), "{line}\n{shown}");
    }
    assert!(
        !shown.contains(|ch: char| ch != '\n' && ch.is_control()),
        "{shown:?}"
    );
}

#[test]
fn every_computer_is_named_in_the_question_the_confirmation_and_the_result() {
    let peers: Vec<_> = (0..40)
        .map(|n| json!({"fingerprint": format!("{n:032x}"), "name": format!("box-{n}")}))
        .collect();
    let fingerprints: Vec<_> = peers.iter().map(|peer| &peer["fingerprint"]).collect();
    let seen = with(seen(), json!({ "computers": fingerprints }));
    let row = with(asking(), json!({ "computers": peers }));
    let added = with(row.clone(), json!({"step": "added"}));
    let run = run(
        vec![open(&row), step("confirm", seen, added)],
        &[CODE],
        "y\n",
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    for n in 0..40 {
        let name = format!("“box-{n}”");
        assert_eq!(run.stdout.matches(&name).count(), 2, "{name}");
    }
}

#[test]
fn an_earlier_entry_a_known_computer_and_a_first_one_have_their_own_sentences() {
    let own_sentences = [
        "It takes the place of “Old Mac”, an earlier entry of the same computer. That entry ends.",
        "It's in your account already. It only gets connected with your computers.",
        "It will work with this computer. There's no other computer to connect it with yet.",
    ];
    let replaces = json!({"replaces": {"fingerprint": OLD, "name": "Old Mac"}});
    for (members, seen, sentence) in [
        (
            replaces,
            with(seen(), json!({ "replaces": OLD })),
            Some(own_sentences[0]),
        ),
        (json!({"in_account": true}), seen(), Some(own_sentences[1])),
        (
            json!({"computers": []}),
            with(seen(), json!({"computers": []})),
            Some(own_sentences[2]),
        ),
        (json!({}), seen(), None),
    ] {
        let row = with(asking(), members.clone());
        let added = with(row.clone(), json!({"step": "added"}));
        let run = run(
            vec![open(&row), step("confirm", seen, added)],
            &[CODE],
            "y\n",
        );
        assert_eq!(run.code, Some(0), "{members}: {}", run.stderr);
        for own in own_sentences {
            assert_eq!(run.stdout.contains(own), sentence == Some(own), "{own}");
        }
        if members["computers"].is_array() {
            assert!(run
                .stdout
                .contains("After that it works with this computer.\n"));
        }
    }
}

#[test]
fn every_answer_but_yes_and_the_end_of_the_input_decline() {
    for answers in ["n\n", "\n", "yep\n", "", &"y".repeat(20_000)] {
        let run = run(vec![open(&asking()), decline()], &[CODE], answers);
        assert_eq!((run.code, run.stderr.as_str()), (Some(1), NOT_ADDED));
        assert!(!run.stdout.contains(CHECK));
    }
}

/// The first answer was for another question.
#[test]
fn a_changed_computer_is_asked_about_again_from_the_start() {
    let changed = with(
        asking(),
        json!({
            "network": {"kind": "other"},
            "computers": [{"fingerprint": LAPTOP, "name": "laptop", "connected": true}],
        }),
    );
    let detail = json!({"reason": "changed", "add": changed});
    let new = json!({"request": REQUEST, "network": "other", "computers": [LAPTOP]});
    let steps = |last: Value| {
        vec![
            open(&asking()),
            refused("confirm", seen(), 3, REFUSED, detail.clone()),
            last,
        ]
    };
    let again = run(
        steps(step("confirm", new, at("added"))),
        &[CODE],
        "y\nadd\n",
    );
    assert_eq!(again.code, Some(0), "{}", again.stderr);
    let (_, second) = again
        .stdout
        .split_once("\nSomething changed in the meantime, so please read it once more.\n\nAdd this computer")
        .expect("the question again");
    assert!(second.contains("Name: “Test Mac”"), "{second}");
    assert!(
        second.contains(
            "  “laptop” (on now)\n\nIt will also work with computers that you add later.\n\nTo add"
        ),
        "{second}"
    );
    assert!(!second.contains("  “server” ("), "{second}");

    let no = run(steps(decline()), &[CODE], "y\ny\n");
    assert_eq!(no.stderr, NOT_ADDED);

    // A new question that can't be read isn't asked.
    let unreadable = json!({"reason": "changed", "add": {"request": REQUEST}});
    let run = run(
        vec![
            open(&asking()),
            refused("confirm", seen(), 3, REFUSED, unreadable),
            decline(),
        ],
        &[CODE],
        "y\ny\n",
    );
    assert_eq!(run.stdout.matches(SAME).count(), 1);
    assert!(run.stderr.ends_with("Not added. Nothing was changed.\n"));
}

/// What was changed about another computer is no new question about this one.
#[test]
fn a_changed_answer_about_another_request_is_not_shown() {
    const ELSEWHERE: &str = "01K00000000000000000000082";
    const AGAIN: &str = "Something changed in the meantime";
    let answers = |request: &str| {
        let changed = with(
            asking(),
            json!({"request": request, "name": "Somebody else's"}),
        );
        let detail = json!({"reason": "changed", "add": changed});
        run(
            vec![
                open(&asking()),
                refused("confirm", seen(), 3, REFUSED, detail),
                decline(),
            ],
            &[CODE],
            "y\nn\n",
        )
    };
    let other = answers(ELSEWHERE);
    assert!(!other.stdout.contains(AGAIN), "{}", other.stdout);
    assert!(!other.stdout.contains("Somebody else's"));
    assert!(other.stderr.ends_with("Not added. Nothing was changed.\n"));
    // The same answer about this request is shown.
    let same = answers(REQUEST);
    assert!(same.stdout.contains(AGAIN), "{}", same.stdout);
    assert!(same.stdout.contains("Somebody else's"));
}

#[test]
fn a_check_that_fails_declines_and_is_not_asked_again() {
    for (exit, code, why) in [
        (
            3,
            "fed_operator_confirmation_refused",
            "It wasn't confirmed that it's you.",
        ),
        (
            3,
            "fed_operator_app_only",
            "On this computer, only Alfonso itself may confirm this. Add the new computer there.",
        ),
        (
            4,
            "fed_not_ready",
            "Connected Devices isn't ready yet. Try again in a minute.",
        ),
    ] {
        let run = run(
            vec![
                open(&asking()),
                refused("confirm", seen(), exit, code, Value::Null),
                decline(),
            ],
            &[CODE],
            "y\ny\n",
        );
        assert_eq!(
            run.stderr,
            format!("ck account: {why} Not added. Nothing was changed.\n")
        );
        assert_eq!(run.stdout.matches(SAME).count(), 1);
    }
}

/// Only Connected Devices knows whether the yes got through when its answer is missing.
#[test]
fn a_lost_answer_to_the_yes_never_says_that_nothing_changed_without_knowing() {
    let lost = json!({"step": "computer-add confirm", "input": seen(), "exit": 9, "reply": null});
    let over = || {
        refused(
            "decline",
            json!({"request": REQUEST}),
            3,
            REFUSED,
            reason("over"),
        )
    };
    let start = || vec![open(&asking()), lost.clone()];
    let after = |more: Vec<Value>| run([start(), more].concat(), &[CODE], "y\n");

    let through = after(vec![over(), read(json!([at("added")]))]);
    assert_eq!(through.code, Some(0), "{}", through.stderr);
    assert!(through.stdout.contains("“Test Mac” is added.\n"));

    for rows in [json!([]), json!([at("failed")])] {
        let gone = after(vec![over(), read(rows)]);
        assert!(gone.stderr.ends_with(" Not added. Nothing was changed.\n"));
    }
    let nobody_knows = after(vec![refused(
        "decline",
        json!({"request": REQUEST}),
        4,
        "not_running",
        Value::Null,
    )]);
    assert!(nobody_knows.stderr.contains(&format!(
        "It isn't known whether “Test Mac” was added. To make sure that it isn't, run `{TAKE_BACK}`."
    )));
    assert!(!nobody_knows.stderr.contains("Nothing was changed"));
}

#[test]
fn it_is_watched_until_the_end_through_unknown_steps_and_missing_answers() {
    let gone = || refused("read", json!({}), 4, "not_running", Value::Null);
    let home = Home::new(vec![
        open(&asking()),
        confirm(&at("deciding")),
        read(json!([at("folding_the_laundry")])),
        gone(),
        read(json!([])),
        read(json!([
            with(
                at("added"),
                json!({"request": "01K00000000000000000000099"})
            ),
            at("approving")
        ])),
        read(json!([with(at("added"), json!({"waiting_there": false}))])),
    ]);
    let waits = home.0.path().join("waits");
    let mut child = home.command(&[CODE]).spawn().unwrap();
    writeln!(child.stdin.take().unwrap(), "y").unwrap();
    child.wait().unwrap();
    assert_eq!(fs::read_to_string(waits).unwrap(), "1\n".repeat(5));
    let run = home.finish(child);
    assert!(run
        .stdout
        .ends_with("“Test Mac” is added.\nIt works with this computer, “server” and “laptop”.\n"));

    // It doesn't watch without an end if nothing answers any more.
    let silent = self::run(
        [
            vec![open(&asking()), confirm(&at("deciding"))],
            (0..=60).map(|_| gone()).collect(),
        ]
        .concat(),
        &[CODE],
        "y\n",
    );
    assert_eq!(silent.code, Some(1));
    assert!(silent
        .stderr
        .contains("Adding “Test Mac” goes on by itself."));
}

#[test]
fn a_row_that_failed_says_why() {
    for (members, why) in [
        (
            json!({"reason": "not_stored"}),
            "It didn't confirm in time, or it couldn't save the account.",
        ),
        (
            json!({"reason": "ended"}),
            "The approval ended before it had joined.",
        ),
        (
            json!({"reason": "a_new_one", "message": "New\nwords."}),
            "Newwords.\n",
        ),
    ] {
        let failed = with(at("failed"), members);
        let run = run(
            vec![
                open(&asking()),
                confirm(&at("deciding")),
                read(json!([failed])),
            ],
            &[CODE],
            "y\n",
        );
        assert_eq!(run.code, Some(1));
        let expected = format!("ck account: “Test Mac” wasn't added. {why}");
        assert!(run.stderr.starts_with(&expected), "{}", run.stderr);
    }
}

fn clock(ms: u64) -> String {
    local_moment(ms).split_once(' ').unwrap().1.to_owned()
}

#[test]
fn a_computer_that_has_to_wait_says_from_when_and_how_to_take_it_back() {
    let soon = NOW + 600_000;
    let much_later = NOW + 3 * 86_400_000;
    for (at_ms, from) in [(soon, clock(soon)), (much_later, local_moment(much_later))] {
        let added = with(at("added"), json!({ "works_at_ms": at_ms }));
        let run = run(vec![open(&asking()), confirm(&added)], &[CODE], "y\n");
        assert!(
            run.stdout.ends_with(&format!(
                "Your other computers let it in from {from}. Until then you can take it back:\n  {TAKE_BACK}\n"
            )),
            "{}",
            run.stdout
        );
    }
    for past in [json!(NOW), Value::Null] {
        let added = with(at("added"), json!({ "works_at_ms": past }));
        let run = run(vec![open(&asking()), confirm(&added)], &[CODE], "y\n");
        assert!(!run.stdout.contains("take it back"), "{}", run.stdout);
    }
}

#[test]
fn a_computer_that_asks_first_or_is_too_old_is_named() {
    let peers = json!([
        {"fingerprint": SERVER, "name": "server", "connected": true, "introduction": "asks_there", "link": "waiting"},
        {"fingerprint": LAPTOP, "name": "laptop", "connected": true, "link": "needs_update"},
    ]);
    let row = with(asking(), json!({ "computers": peers }));
    let added = with(row.clone(), json!({"step": "added"}));
    let run = run(vec![open(&row), confirm(&added)], &[CODE], "y\n");
    assert!(run
        .stdout
        .contains("  “server” (on now, asks there first)\n"));
    assert!(run.stdout.ends_with(
        "“server” asks first. Somebody has to allow it there.\n“laptop” is too old to let it in. Run `ck upgrade` there.\n"
    ), "{}", run.stdout);
}

#[test]
fn a_refused_code_says_why_and_when_to_try_again() {
    let again = clock(NOW + 5_400_000);
    for (detail, text) in [
        (reason("wrong_code"), "That code didn't match. Use the one that the new computer shows now.".to_owned()),
        (reason("in_other_account"), "The new computer belongs to another account. Take it out there first: run `ck account devices leave` on it.".into()),
        (json!({"reason": "rate_limited", "retry_after_s": 5_400}), format!("Too many tries. Try again at {again}.")),
        (json!({"reason": "too_many_codes", "retry_after_s": 5_400}), format!("Too many codes that didn't lead to a new computer. Try again at {again}.")),
        (json!({"reason": "add_limit", "retry_after_s": 5_400}), format!("You have added as many computers from other networks as you can for now. Try again at {again}, or do it in the same network.")),
        (reason("a_new_one"), "Words of its own.".into()),
    ] {
        let run = run(
            vec![refused("open", json!({"code": CODE}), 3, REFUSED, detail)],
            &[CODE],
            "y\n",
        );
        assert_eq!((run.code, run.stderr), (Some(1), format!("ck account: {text}\n")));
        assert_eq!(run.stdout, "Looking for the computer…\n");
    }
}

#[test]
fn a_question_that_cannot_be_read_is_declined() {
    let mut row = asking();
    row["computers"].take();
    let run = run(vec![open(&row), decline()], &[CODE], "y\n");
    assert_eq!(run.code, Some(1));
    assert!(run.stderr.ends_with("Not added. Nothing was changed.\n"));
    assert!(!run.stdout.contains("Test Mac"));
}

/// The code is used up by then, and the yes was given, so the same code only shows how far it is.
#[test]
fn the_same_code_again_after_the_yes_asks_nothing() {
    let run = run(
        vec![open(&at("approving")), read(json!([at("added")]))],
        &[CODE],
        "",
    );
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(!run.stdout.contains(SAME));
}

#[test]
fn an_older_connected_devices_points_to_the_upgrade() {
    for (first, args) in [
        ("open", &[CODE][..]),
        ("read", &[][..]),
        ("take-back", &["--take-back", REQUEST][..]),
    ] {
        let run = run(
            vec![json!({
                "step": format!("computer-add {first}"), "usage_error": true, "exit": 1,
                "stderr": "ck-callosum: unknown command 'computer-add'\nRun 'ck callosum --help' for usage.",
            })],
            args,
            "",
        );
        assert_eq!(
            (run.code, run.stderr.as_str()),
            (
                Some(1),
                "ck account: Connected Devices on this computer can't do this yet. Run `ck upgrade`.\n"
            )
        );
    }
}

#[test]
fn taking_back_asks_nothing_and_says_what_happened() {
    let input = || json!({ "request": REQUEST });
    let take_back = |step: Value| {
        let home = Home::new(vec![step]);
        // It works for a script, too.
        let mut command = home.command(&["--take-back", REQUEST]);
        command.env_remove("CK_ACCOUNT_TEST_ASSUME_TTY");
        let child = command.stdin(Stdio::null()).spawn().unwrap();
        home.finish(child)
    };
    for (state, text) in [
        (
            "taken_back",
            "“Test Mac” is taken back. It has no access to your account.\n",
        ),
        (
            "taking_back",
            "“Test Mac” is being taken back. This computer lets it in no more. CortexKit is still being told, and that goes on by itself.\n",
        ),
    ] {
        let run = take_back(step("take-back", input(), at(state)));
        assert_eq!((run.code, run.stdout.as_str()), (Some(0), text));
    }
    for (why, text) in [
        ("already_joined", "It has joined your account already. To remove it, run `ck account devices remove` with its name.\n"),
        ("over", "There's nothing to take back any more. To see your computers, run `ck account devices list`.\n"),
        ("not_connected", "This computer can't reach CortexKit right now. Check its internet connection, then try again. It wasn't taken back.\n"),
    ] {
        let run = take_back(refused("take-back", input(), 3, REFUSED, reason(why)));
        assert_eq!((run.code, run.stderr), (Some(1), format!("ck account: {text}")));
    }
    assert_eq!(run(vec![], &["--take-back", "Test Mac"], "").code, Some(1));
}

#[cfg(unix)]
mod ctrl_c {
    use super::*;
    use std::{io::Read, net::TcpListener, os::unix::process::ExitStatusExt};

    fn interrupt(child: &Child) {
        // The child belongs to this test and hasn't been waited for.
        assert_eq!(
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) },
            0
        );
    }

    /// Presses Ctrl-C once `ready` has returned, and gives back what went to stderr.
    fn pressed(
        steps: Vec<Value>,
        args: &[&str],
        answers: &str,
        ready: impl FnOnce(&mut Child),
    ) -> String {
        let home = Home::new(steps);
        let mut child = home.command(args).spawn().unwrap();
        // It stays open: the end of the input would be an answer.
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(answers.as_bytes()).unwrap();
        ready(&mut child);
        interrupt(&child);
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGINT));
        home.finish(child).stderr
    }

    fn pressed_at(prompt: &'static str, steps: Vec<Value>, args: &[&str]) -> String {
        pressed(steps, args, "", |child| {
            let mut shown = Vec::new();
            let stdout = child.stdout.as_mut().unwrap();
            while !shown.ends_with(prompt.as_bytes()) {
                let mut byte = [0];
                stdout.read_exact(&mut byte).expect("the prompt appears");
                shown.push(byte[0]);
            }
        })
    }

    /// The step reports by a connection that it runs, and never answers.
    fn pressed_during(mut steps: Vec<Value>, waiting: usize) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        steps[waiting]["release_socket"] = json!(listener.local_addr().unwrap().to_string());
        let mut connection = None;
        let stderr = pressed(steps, &[CODE], "y\n", |_| {
            connection = Some(listener.accept().unwrap());
        });
        // The helper didn't outlive the program.
        let (mut socket, _) = connection.unwrap();
        assert!(matches!(socket.read(&mut [0]), Ok(0) | Err(_)));
        stderr
    }

    #[test]
    fn at_the_question_it_declines() {
        let not_added = "\nNot added. Nothing was changed.\n";
        assert_eq!(
            pressed_at(SAME, vec![open(&asking()), decline()], &[CODE]),
            not_added
        );
        let prompt = "Type the 12 digits that the new computer shows: ";
        assert_eq!(pressed_at(prompt, vec![read(json!([]))], &[]), not_added);
    }

    #[test]
    fn during_the_check_it_declines() {
        let steps = vec![open(&asking()), confirm(&at("deciding")), decline()];
        assert_eq!(
            pressed_during(steps, 1),
            "\nNot added. Nothing was changed.\n"
        );
    }

    #[test]
    fn during_the_look_up_it_ends_the_wait() {
        let stderr = pressed_during(vec![open(&asking())], 0);
        assert!(
            stderr.starts_with("\nStopped. Nothing was added."),
            "{stderr}"
        );
    }

    #[test]
    fn after_the_yes_it_only_ends_the_watching() {
        let goes_on =
            format!("\nAdding “Test Mac” goes on by itself. To take it back, run `{TAKE_BACK}`.\n");
        let steps = vec![
            open(&asking()),
            confirm(&at("deciding")),
            read(json!([at("approving")])),
        ];
        assert_eq!(pressed_during(steps, 2), goes_on);

        // The yes got through although its answer didn't arrive here.
        let over = refused(
            "decline",
            json!({"request": REQUEST}),
            3,
            REFUSED,
            reason("over"),
        );
        let steps = vec![
            open(&asking()),
            confirm(&at("deciding")),
            over,
            read(json!([at("approving")])),
        ];
        assert_eq!(pressed_during(steps, 1), goes_on);
    }
}

/// The answers of the real Connected Devices, as it recorded them.
mod recorded {
    use super::*;

    fn cases() -> Value {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/computer-add-ops-v1/cases.json");
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    fn printed(text: &Value) -> Value {
        serde_json::from_str(text.as_str().unwrap()).unwrap()
    }

    #[test]
    fn every_recorded_refusal_has_a_sentence() {
        for refusal in cases()["refusals"].as_array().unwrap() {
            let run = run(
                vec![json!({"step": "computer-add open", "input": {"code": CODE},
                    "exit": refusal["exit"], "reply": printed(&refusal["stdout"])})],
                &[CODE],
                "add\n",
            );
            // The words of Connected Devices are only for a reason that says nothing by itself.
            let theirs = format!(
                "ck account: {}\n",
                refusal["response"]["error"]["message"].as_str().unwrap()
            );
            assert_eq!(run.code, Some(1), "{}", refusal["reason"]);
            assert_eq!(
                run.stderr == theirs,
                refusal["reason"] == "challenge_expired",
                "{}: {}",
                refusal["reason"],
                run.stderr
            );
        }
    }

    #[test]
    fn the_recorded_way_goes_through() {
        let cases = cases();
        let of = |method: &str| {
            let method = format!("callosum.computer_add_{method}");
            cases["operations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|one| one["method"] == method.as_str())
                .unwrap()
                .clone()
        };
        let recorded = |method: &str, input: Value| {
            let one = of(method);
            json!({"step": format!("computer-add {method}"), "input": input,
                "exit": one["cli"]["exit"], "reply": printed(&one["cli"]["stdout"])})
        };
        let steps = vec![
            recorded("open", json!({"code": CODE})),
            recorded("confirm", of("confirm")["params"].clone()),
            recorded("read", json!({})),
        ];
        let run = run(steps, &[CODE], "add\n");
        assert_eq!(
            (run.code, run.stderr.as_str()),
            (Some(0), ""),
            "{}",
            run.stdout
        );
        for line in [
            "  Name: “North Studio”\n",
            "  ! It isn't in this computer's network.\n  ! CortexKit sees it near Pine Lake, CA.\n",
            "  ! It works only after ten minutes.\n",
            "“North Studio” is added.\nIt works with this computer.\n",
        ] {
            assert!(run.stdout.contains(line), "{line}{}", run.stdout);
        }
    }
}
