//! A sign-in whose browser gets only the one-time address: `--pair --json --sign-in`, where the
//! app opens it, and a terminal login that opens the browser itself. The runs that apps test
//! against are recorded in `fixtures/login-pair-sign-in-json-v1`.

use super::*;
use sha2::{Digest, Sha256};
use std::path::Path;

const OTHER_ACCOUNT: &str = "01K00000000000000000000F99";
const STOPPED: &str = "Somebody else on this computer opened this sign-in, too, so it was stopped. Nothing was changed. Try again.";
const CANCELLED: &str = "The sign-in was ended in the browser. Nothing was changed.";

/// The address that the test build noted in place of opening a browser with it.
#[cfg(unix)]
pub(super) fn opened_address(log: &Path) -> String {
    let opened = fs::read_to_string(log).unwrap();
    let address = opened.lines().next().unwrap().to_owned();
    assert_one_time(&address);
    address
}

/// Nothing in the address leads to the sign-in without the listener.
fn assert_one_time(address: &str) {
    let rest = address.strip_prefix("http://127.0.0.1:").unwrap();
    let (port, secret) = rest.split_once("/open/").unwrap();
    assert!(port.parse::<u16>().is_ok(), "{address}");
    assert_eq!(URL_SAFE_NO_PAD.decode(secret).unwrap().len(), 32);
}

/// Asks for the one-time address as a browser that has `cookie`.
pub(super) fn get(address: &str, cookie: Option<&str>) -> String {
    let url = reqwest::Url::parse(address).unwrap();
    let port = url.port().unwrap();
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    let cookie = cookie.map_or_else(String::new, |cookie| format!("Cookie: {cookie}\r\n"));
    write!(
        stream,
        "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{cookie}Connection: close\r\n\r\n",
        url.path()
    )
    .unwrap();
    read_http(&mut stream)
}

impl Fresh {
    /// The reply leads the first browser to the real sign-in page.
    pub(super) fn assert_opens(&self, reply: &str) {
        assert!(reply.starts_with("HTTP/1.1 303"), "{reply}");
        let url = approval_url(&self.server.base, &self.flow_id, &self.open_token);
        assert!(reply.contains(&format!("\r\nLocation: {url}\r\n")));
    }

    fn assert_no_registration(&self) {
        for request in self.server.requests() {
            assert!(
                [
                    "/v1/machine/token/challenge",
                    "/v1/machine/enroll/start",
                    "/v1/machine/complete/challenge"
                ]
                .contains(&request.path.as_str()),
                "{}",
                request.path
            );
        }
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/login-pair-sign-in-json-v1")
}

fn sign_in_command(replay: &PairReplay, base: &str, script: Vec<Value>) -> Command {
    let mut command = replay.command(base, script, None);
    command.arg("--sign-in");
    command
}

/// Reads the two lines before the sign-in and returns the one-time address with the rest of
/// the recorded run.
fn until_the_browser(stream: &Stream, fresh: &Fresh, name: &str) -> (String, Vec<Value>) {
    let mut lines: Vec<Value> = fs::read_to_string(fixtures().join(name))
        .unwrap()
        .lines()
        .map(|line| {
            let line = line.replace("https://account.cortexkit.io", &fresh.server.base);
            serde_json::from_str(&line).unwrap()
        })
        .collect();
    let after = lines.split_off(2);
    assert_one_time(s(&lines[0], "open"));
    let link = stream.lines.recv_timeout(Duration::from_secs(100)).unwrap();
    let link: Value = serde_json::from_str(&link).unwrap();
    let open = s(&link, "open").to_owned();
    assert_one_time(&open);
    assert!(!open.contains(&fresh.open_token));
    // The port and the secret differ in every run.
    lines[0]["open"] = json!(open);
    assert!(link == lines[0], "the link differs from {name}");
    assert_eq!(
        s(&link, "url"),
        approval_url(&fresh.server.base, &fresh.flow_id, &fresh.open_token)
    );
    stream.expect(lines[1].clone());
    (open, after)
}

/// A run that ends after the sign-in without having registered anything.
fn ends(
    replay: &PairReplay,
    fresh: Fresh,
    script: Vec<Value>,
    name: &str,
    exit: i32,
    act: fn(&Fresh, &str),
) {
    let mut stream = Stream::start(&mut sign_in_command(replay, &fresh.server.base, script));
    let (open, after) = until_the_browser(&stream, &fresh, name);
    act(&fresh, &open);
    stream.finish(after, exit);
    assert_no_pair_files(replay);
    fresh.assert_no_registration();
    replay.finish_script();
    fresh.server.finish();
}

fn joining(replay: &PairReplay, base: &str) -> Vec<Value> {
    vec![
        replay.material(base),
        no_copy(),
        replay.proofs(),
        replay.adopt(),
        replay.status("pending"),
        replay.status("active"),
    ]
}

fn joins_as_recorded(replay: &PairReplay, earlier: Vec<Step>, name: &str) {
    let fresh = Fresh::build(
        replay,
        earlier,
        true,
        start_again::join_steps(replay),
        ACCOUNT,
    );
    let script = joining(replay, &fresh.server.base);
    let mut stream = Stream::start(&mut sign_in_command(replay, &fresh.server.base, script));
    let (open, after) = until_the_browser(&stream, &fresh, name);
    let reply = get(&open, None);
    fresh.assert_opens(&reply);
    // The person reloads.
    let cookie = reply
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .unwrap();
    fresh.assert_opens(&get(&open, Some(cookie.split(';').next().unwrap())));
    fresh.return_code();
    stream.finish(after, 0);
    start_again::assert_joined(replay);
    replay.finish_script();
    fresh.server.finish();
}

#[test]
fn an_app_signs_in_without_naming_the_account_and_hears_who_it_was() {
    joins_as_recorded(&PairReplay::new(), vec![], "joined.jsonl");
}

/// The page can let the person pick another way than the default that the start asks for.
#[test]
fn another_way_picked_on_the_page_is_what_the_line_names() {
    let mut replay = PairReplay::with_method("google");
    replay.asked_method = Some("github");
    joins_as_recorded(&replay, vec![], "joined-without-a-name.jsonl");
}

/// This computer's record names an account that it isn't in: its key was removed there, or it
/// only asked to join. That must never stop anybody.
#[test]
fn a_record_of_an_account_that_this_computer_left_stops_nobody() {
    let replay = account_key::removed_from(OTHER_ACCOUNT);
    joins_as_recorded(&replay, vec![account_key::key_is_revoked()], "joined.jsonl");

    let replay = PairReplay::new();
    let mut record = ended_request_record(&replay);
    record.account = OTHER_ACCOUNT.into();
    record.save(&replay.run.paths.machine).unwrap();
    joins_as_recorded(&replay, vec![], "joined.jsonl");
}

/// What a request that ended without a yes leaves.
fn ended_request_record(replay: &PairReplay) -> Machine {
    Machine {
        account: ACCOUNT.into(),
        key_id: None,
        public_key_hex: s(&replay.replay.computer()["device"], "machine_ed25519_hex").into(),
        label: s(replay.replay.computer(), "name").into(),
        vault_key_id: Some(MACHINE_KEY_ID.into()),
        enrollment_jti: None,
        signin_method: Some("github".into()),
    }
}

fn without_a_result() -> PairReplay {
    let mut replay = PairReplay::new();
    replay.ends_before_a_result = true;
    replay
}

#[test]
fn a_second_browser_stops_the_sign_in_and_reads_why() {
    let replay = without_a_result();
    let fresh = Fresh::new(&replay, false, vec![]);
    let script = vec![replay.material(&fresh.server.base), cancel()];
    ends(&replay, fresh, script, "stopped.jsonl", 1, |fresh, open| {
        fresh.assert_opens(&get(open, None));
        let page = get(open, None);
        assert!(page.starts_with("HTTP/1.1 409"), "{page}");
        assert!(page.contains(STOPPED));
        assert!(!page.contains(&fresh.open_token));
    });
}

#[test]
fn a_sign_in_that_did_not_come_through_the_app_adds_nothing() {
    let replay = PairReplay::new();
    let fresh = Fresh::new(&replay, false, vec![]);
    let script = vec![replay.material(&fresh.server.base), cancel()];
    ends(&replay, fresh, script, "opened-url.jsonl", 1, |fresh, _| {
        fresh.return_code()
    });
}

#[test]
fn a_sign_in_that_ends_in_the_browser_ends_the_run_at_once() {
    let replay = without_a_result();
    let fresh = Fresh::new(&replay, false, vec![]);
    let script = vec![replay.material(&fresh.server.base), cancel()];
    ends(
        &replay,
        fresh,
        script,
        "cancelled.jsonl",
        1,
        |fresh, open| {
            fresh.assert_opens(&get(open, None));
            fresh.end_in_the_browser();
        },
    );

    // The same without --sign-in.
    let replay = without_a_result();
    let fresh = Fresh::new(&replay, false, vec![]);
    let script = vec![replay.material(&fresh.server.base), cancel()];
    let mut stream = Stream::start(&mut replay.command(&fresh.server.base, script, Some(ACCOUNT)));
    stream.expect(json!({"event": "link", "url": approval_url(&fresh.server.base, &fresh.flow_id, &fresh.open_token),
        "comparison_phrase": PHRASE, "sensitive": true}));
    stream.expect(json!({"event": "waiting", "for": "sign_in"}));
    fresh.end_in_the_browser();
    stream.finish(vec![refused("sign_in_cancelled", CANCELLED)], 1);
    assert_no_pair_files(&replay);
    replay.finish_script();
    fresh.server.finish();
}

impl Fresh {
    fn end_in_the_browser(&self) {
        let reply = self.bring("error=declined");
        self.assert_redirect(&reply, "/sign-in-stopped");
    }
}

/// Connected Devices really is in another account. Its answer names that one.
#[test]
fn a_computer_in_another_account_is_refused_before_anything_is_registered() {
    let replay = PairReplay::new();
    let asked = Asked {
        pair: false,
        paste: false,
    };
    let fresh = Fresh::build_mode(&replay, vec![], false, vec![], ACCOUNT, asked);
    let script = vec![account_key::joined_in(&replay, OTHER_ACCOUNT)];
    ends(
        &replay,
        fresh,
        script,
        "in-another-account.jsonl",
        3,
        |fresh, open| {
            fresh.assert_opens(&get(open, None));
            fresh.return_code();
        },
    );
}

#[test]
fn the_option_goes_only_with_pair_json_and_without_a_named_account() {
    for args in [
        &["--sign-in"][..],
        &["--sign-in", "--pair"],
        &["--sign-in", "--json"],
        &["--sign-in", "--pair", "--json", "--account", ACCOUNT],
        &["--sign-in", "--pair", "--json", "--signed-in"],
        &["--sign-in", "--pair", "--json", "--resume"],
        &["--sign-in", "--pair", "--json", "--paste"],
        &["--sign-in", "--pair", "--json", "--no-pair"],
        &["--sign-in", "--methods"],
    ] {
        let replay = PairReplay::new();
        let output = output_of(replay.cli("http://127.0.0.1:1").arg("login").args(args));
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn the_recorded_lines_match_their_checksums() {
    let sums = fs::read_to_string(fixtures().join("SHA256SUMS")).unwrap();
    let mut pinned = Vec::new();
    for line in sums.lines() {
        let (expected, name) = line.split_once("  ").unwrap();
        let bytes = fs::read(fixtures().join(name)).unwrap();
        assert_eq!(expected, hex(&Sha256::digest(bytes)), "{name}");
        pinned.push(name.to_owned());
    }
    let mut files: Vec<_> = fs::read_dir(fixtures())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "SHA256SUMS")
        .collect();
    files.sort();
    assert_eq!(pinned, files);
}

/// The Linux stand-in for a person at the terminal is a pseudoterminal, which Windows lacks.
#[cfg(unix)]
mod terminal {
    use super::permissions::{check, PtyLogin, LOCAL_QUESTION, WILL_ASK, WILL_NOT_ASK};
    use super::*;

    const WAITS: &str = "Waiting for you to approve in the browser.";
    const JOINS: &str = "This computer joins @pair-vector's account.";

    /// Starts a login that opens the browser here, and returns it with the opened address.
    fn opened(replay: &PairReplay, base: &str, script: Vec<Value>) -> (PtyLogin, String) {
        let mut terminal = started(replay, base, script, &[], |_| {});
        terminal.until("Select 1-2");
        terminal.answer("1");
        terminal.until(WAITS);
        let address = opened_address(&browser_log(replay));
        (terminal, address)
    }

    fn browser_log(replay: &PairReplay) -> PathBuf {
        replay.run._dir.path().join("browser.log")
    }

    fn started(
        replay: &PairReplay,
        base: &str,
        script: Vec<Value>,
        args: &[&str],
        change: fn(&mut Command),
    ) -> PtyLogin {
        let mut command = replay.pair_command(base, script, None);
        command
            .args(["--method", "github"])
            .args(args)
            .env("CK_ACCOUNT_TEST_BROWSER_LOG", browser_log(replay))
            .env("DISPLAY", ":0");
        change(&mut command);
        PtyLogin::start(&mut command)
    }

    fn assert_exit(terminal: &mut PtyLogin, code: i32) {
        let status = wait_for_exit(&mut terminal.child);
        assert_eq!(status.code(), Some(code), "{}", terminal.shown);
    }

    /// The person is asked, says no, and nothing is registered.
    fn is_asked(mut terminal: PtyLogin, replay: &PairReplay, fresh: Fresh) {
        terminal.until(LOCAL_QUESTION);
        assert!(!terminal.shown.contains("This computer joins"));
        terminal.answer("no");
        terminal.until(&machine::Error::JoinDeclined.to_string());
        assert_exit(&mut terminal, 1);
        fresh.assert_no_registration();
        replay.finish_script();
        fresh.server.finish();
    }

    fn asks_here(replay: &PairReplay, base: &str) -> Vec<Value> {
        vec![
            replay.material(base),
            check(ACCOUNT, WILL_NOT_ASK, "", 0),
            cancel(),
        ]
    }

    #[test]
    fn a_browser_that_this_program_opened_needs_no_answer() {
        let replay = PairReplay::new();
        let fresh = Fresh::new(&replay, true, start_again::join_steps(&replay));
        let mut script = joining(&replay, &fresh.server.base);
        script.insert(1, check(ACCOUNT, WILL_NOT_ASK, "", 0));
        let (mut terminal, address) = opened(&replay, &fresh.server.base, script);
        fresh.assert_opens(&get(&address, None));
        fresh.return_code();
        terminal.until(JOINS);
        assert_exit(&mut terminal, 0);
        assert!(!terminal.shown.contains(LOCAL_QUESTION));
        start_again::assert_joined(&replay);
        replay.finish_script();
        fresh.server.finish();
    }

    #[test]
    fn a_result_that_did_not_come_through_the_opened_address_is_asked_about() {
        let replay = PairReplay::new();
        let fresh = Fresh::new(&replay, false, vec![]);
        let script = asks_here(&replay, &fresh.server.base);
        let (terminal, _) = opened(&replay, &fresh.server.base, script);
        fresh.return_code();
        is_asked(terminal, &replay, fresh);
    }

    #[test]
    fn a_link_that_the_person_opens_is_asked_about() {
        let replay = PairReplay::new();
        let fresh = Fresh::new(&replay, false, vec![]);
        let script = asks_here(&replay, &fresh.server.base);
        let mut terminal = started(
            &replay,
            &fresh.server.base,
            script,
            &["--no-browser"],
            |_| {},
        );
        terminal.until(WAITS);
        assert!(terminal.shown.contains("Open this page in a browser: "));
        assert!(!browser_log(&replay).exists());
        fresh.return_code();
        is_asked(terminal, &replay, fresh);
    }

    #[test]
    fn a_pasted_code_is_asked_about() {
        let replay = PairReplay::new();
        let asked = Asked {
            pair: true,
            paste: true,
        };
        let fresh = Fresh::build_mode(&replay, vec![], false, vec![], ACCOUNT, asked);
        let script = asks_here(&replay, &fresh.server.base);
        let mut terminal = started(&replay, &fresh.server.base, script, &["--paste"], |_| {});
        terminal.until("Paste the completion code");
        terminal.answer(&fresh.completion_code);
        is_asked(terminal, &replay, fresh);
    }

    /// The browser reports a failure, so the real address is on the screen, too. Even if the
    /// one-time address was used after all, nobody knows which way the result came.
    #[test]
    fn a_browser_that_could_not_be_started_is_asked_about() {
        let replay = PairReplay::new();
        let fresh = Fresh::new(&replay, false, vec![]);
        let script = asks_here(&replay, &fresh.server.base);
        let mut terminal = started(&replay, &fresh.server.base, script, &[], |command| {
            command.env("CK_ACCOUNT_TEST_BROWSER_FAILS", "1");
        });
        terminal.until("Select 1-2");
        terminal.answer("1");
        terminal.until(WAITS);
        terminal.until("Open this page in a browser: ");
        fresh.assert_opens(&get(&opened_address(&browser_log(&replay)), None));
        fresh.return_code();
        is_asked(terminal, &replay, fresh);
    }

    #[test]
    fn a_changed_account_is_asked_about() {
        // The service says that this computer's key was removed from the other account.
        let replay = account_key::removed_from(OTHER_ACCOUNT);
        let earlier = vec![account_key::key_is_revoked()];
        let fresh = Fresh::build(&replay, earlier, false, vec![], ACCOUNT);
        let script = asks_here(&replay, &fresh.server.base);
        let (mut terminal, address) = opened(&replay, &fresh.server.base, script);
        fresh.assert_opens(&get(&address, None));
        fresh.return_code();
        terminal.until(&format!(
            "This computer was previously in account {OTHER_ACCOUNT}."
        ));
        is_asked(terminal, &replay, fresh);

        // Only the saved record names the other account, for example after its lost key was
        // replaced in an earlier run.
        let replay = PairReplay::new();
        let mut record = ended_request_record(&replay);
        record.account = OTHER_ACCOUNT.into();
        record.save(&replay.run.paths.machine).unwrap();
        let fresh = Fresh::new(&replay, false, vec![]);
        let script = asks_here(&replay, &fresh.server.base);
        let (terminal, address) = opened(&replay, &fresh.server.base, script);
        fresh.assert_opens(&get(&address, None));
        fresh.return_code();
        is_asked(terminal, &replay, fresh);
    }

    #[test]
    fn connected_devices_still_asks_its_own_question() {
        let replay = PairReplay::new();
        let fresh = Fresh::new(&replay, false, vec![]);
        let script = vec![
            replay.material(&fresh.server.base),
            check(ACCOUNT, WILL_ASK, "", 0),
            permissions::confirm(1),
            cancel(),
        ];
        let (mut terminal, address) = opened(&replay, &fresh.server.base, script);
        fresh.assert_opens(&get(&address, None));
        fresh.return_code();
        terminal.until("This computer wasn't connected.");
        assert_exit(&mut terminal, 1);
        assert!(!terminal.shown.contains("This computer joins"));
        assert_no_pair_files(&replay);
        replay.finish_script();
        fresh.server.finish();
    }

    #[test]
    fn a_second_browser_or_an_end_in_the_browser_ends_the_login_at_once() {
        for (second_browser, message) in [(true, STOPPED), (false, CANCELLED)] {
            let replay = without_a_result();
            let fresh = Fresh::new(&replay, false, vec![]);
            let script = vec![replay.material(&fresh.server.base), cancel()];
            let (mut terminal, address) = opened(&replay, &fresh.server.base, script);
            fresh.assert_opens(&get(&address, None));
            if second_browser {
                assert!(get(&address, None).starts_with("HTTP/1.1 409"));
            } else {
                fresh.end_in_the_browser();
            }
            terminal.until(message);
            assert_exit(&mut terminal, 1);
            assert_no_pair_files(&replay);
            replay.finish_script();
            fresh.server.finish();
        }
    }
}
