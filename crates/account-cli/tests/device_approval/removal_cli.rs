//! Synthetic CLI runs for the removal protocol. The stand-in makes the
//! sealed completion challenge from the actual ephemeral key sent by the binary.

use super::{signed_removal::*, *};
use std::{
    io::Write,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread::{self, JoinHandle},
};

#[path = "removal_cli_checklist.rs"]
mod checklist_cases;
#[path = "removal_cli_compatibility.rs"]
mod compatibility_cases;
#[path = "removal_cli_decisions.rs"]
mod decision_cases;
#[path = "removal_cli_discovery.rs"]
mod discovery_cases;
#[path = "removal_cli_impact.rs"]
mod impact_cases;
#[path = "removal_cli_output.rs"]
mod output_cases;
#[path = "removal_cli_refusals.rs"]
mod refusal_cases;
#[path = "removal_cli_signatures.rs"]
mod signature_cases;

const ACCOUNT_ROUTE: &str = "/v1/machine/account";
const COMPLETE_CHALLENGE: &str = "/v1/machine/complete/challenge";
const COMPLETE: &str = "/v1/machine/complete";
const TARGET: &str = "Build server";
const EXTRA_KEY: &str = "01J00000000000000000000009";
const ANOTHER_ENTRY: &str =
    "Another entry of that computer may still be there. Check with `ck callosum devices list`.";
const FINAL: &str = "This decision is final. Your other devices are still being told.";
const BACKUP: &str = "If you use cloud backup, your other computers normally shut the removed computer out of it within minutes. To be sure, look at the Backup page in Alfonso on one of them: if the computer is still listed there, remove it there, too. If no other computer uses the backup, the removed one keeps its access until you recover the backup with your recovery key on another computer.";
const CHECKLIST_UNKNOWN: &str = "CortexKit can't tell which keys or passwords were on that computer. Change the ones you used there.";
const CHECKLIST_HEADING: &str = "Keys and passwords to change";
const UNCERTAIN: &str = "It is not known whether Build server was removed. Run `ck account devices list` before you try again.";
const CODE: &str = NONCE;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    Pipe,
    AssumeTerminal,
    Pty,
    ClosedOutput,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandoffMode {
    Paste,
    Headless,
    Loopback,
    Decline,
}

struct Run {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
    requests: Vec<Request>,
    signatures: usize,
    checklist_calls: Vec<Vec<String>>,
}

impl Run {
    fn success(&self, yes: bool) {
        assert_eq!(self.status.success(), yes, "unexpected CLI exit status");
    }

    fn text(&self, text: &str) {
        assert!(
            self.stdout.contains(text) || self.stderr.contains(text),
            "missing expected text: {text}"
        );
    }

    fn omits(&self, text: &str) {
        assert!(
            !self.stdout.contains(text) && !self.stderr.contains(text),
            "unexpected text: {text}"
        );
    }

    fn omits_credential(&self, credential: &str) {
        assert!(
            !self.stdout.contains(credential) && !self.stderr.contains(credential),
            "credential in terminal output"
        );
    }

    fn counts(&self, account: usize, calls: [usize; 7]) {
        let count = |path| self.requests.iter().filter(|r| r.path == path).count();
        assert_eq!(count(ACCOUNT_ROUTE), account, "account reads");
        assert_eq!(
            [
                count(START),
                count(COMPLETE_CHALLENGE),
                count(COMPLETE),
                count(CHALLENGE),
                count(DECIDE),
                self.requests
                    .iter()
                    .filter(|r| r.method == "DELETE")
                    .count(),
                self.requests
                    .iter()
                    .filter(|r| r.path.starts_with("/v1/login/"))
                    .count(),
            ],
            calls,
            "start, complete challenge, complete, removal challenge, decision, DELETE, login",
        );
    }
}

// A pseudo-terminal attaches both CLI streams to a terminal without changing
// the binary's terminal detection. Disable echo so completion codes do not
// reach the capture.
const PTY_DRIVER: &str = r#"
import errno, os, pty, select, subprocess, sys, termios
answer = sys.stdin.buffer.read()
master, slave = pty.openpty()
attrs = termios.tcgetattr(slave)
attrs[3] &= ~termios.ECHO
termios.tcsetattr(slave, termios.TCSANOW, attrs)
child = subprocess.Popen(sys.argv[1:], stdin=slave, stdout=slave)
os.close(slave)
if answer:
    os.write(master, answer)
while True:
    if not select.select([master], [], [], 20)[0]:
        child.kill()
        child.wait()
        sys.exit("No terminal output before deadline")
    try:
        data = os.read(master, 8192)
    except OSError as err:
        if err.errno != errno.EIO:
            raise
        break
    if not data:
        break
    sys.stdout.buffer.write(data)
sys.exit(child.wait())
"#;

fn run_cli(
    steps: Vec<Step>,
    args: &[&str],
    input: Input,
    handoff: HandoffMode,
    answers: &str,
) -> Run {
    let stdout = if input == Input::ClosedOutput {
        platform::closed_stdout()
    } else {
        Stdio::piped()
    };
    run_cli_with_stdout(steps, args, input, handoff, answers, stdout)
}

fn run_cli_with_stdout(
    steps: Vec<Step>,
    args: &[&str],
    input: Input,
    handoff: HandoffMode,
    answers: &str,
    stdout: Stdio,
) -> Run {
    run_cli_with_setup(steps, args, input, handoff, answers, stdout, |_| {})
}

fn run_cli_with_setup(
    steps: Vec<Step>,
    args: &[&str],
    input: Input,
    handoff: HandoffMode,
    answers: &str,
    stdout: Stdio,
    setup: impl FnOnce(&std::path::Path),
) -> Run {
    let server = StandIn::new(steps);
    let home = temp_state_home();
    machine_state()
        .save(&home.path().join("cortexkit/account/machine.json"))
        .unwrap();
    let vault = fake_vault(home.path());
    fs::write(home.path().join("vault-ids.json"), r#"["relay:github"]"#).unwrap();
    setup(home.path());
    let browser_log = home.path().join("browser-log");
    let binary = env!("CARGO_BIN_EXE_ck-account");
    let mut command = if input == Input::Pty {
        let mut command = Command::new("python3");
        command.args(["-c", PTY_DRIVER, binary]);
        command
    } else {
        Command::new(binary)
    };
    command
        .env(platform::STATE_ENV, home.path())
        .env("HOME", home.path())
        .env("CK_AUTH_BIN", vault)
        .env("CK_BIN", callosum_list_helper_path(home.path()))
        .env("CK_ACCOUNT_TEST_BROWSER_LOG", &browser_log)
        .env_remove("CK_ACCOUNT_TEST_ASSUME_TTY")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("MIR_SOCKET")
        .args([
            "--base-url",
            &server.base,
            "--relay-base-url",
            &server.base,
            "--no-browser",
        ]);
    if input == Input::AssumeTerminal {
        command.env("CK_ACCOUNT_TEST_ASSUME_TTY", "1");
    }
    if matches!(handoff, HandoffMode::Loopback | HandoffMode::Decline) {
        command.env("DISPLAY", ":91");
    } else if handoff == HandoffMode::Paste {
        command.arg("--paste");
    }
    let mut child = command
        .args(["devices", "remove"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    if let Err(error) = stdin.write_all(answers.as_bytes()) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let requests = server.requests();
    server.finish();
    let signed = fs::read_to_string(home.path().join("signed-payloads")).unwrap_or_default();
    let run = Run {
        status: output.status,
        stdout: String::from_utf8(output.stdout)
            .unwrap()
            .replace("\r\n", "\n"),
        stderr: String::from_utf8(output.stderr).unwrap(),
        requests,
        signatures: signed
            .lines()
            .filter(|line| line.starts_with("cortexkit-machine-removal-authorize|"))
            .count(),
        checklist_calls: fs::read_to_string(home.path().join("vault-checklist.calls"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect(),
    };
    assert!(
        !browser_log.exists(),
        "--no-browser must not open a browser"
    );
    for credential in [
        CODE,
        WORKER_JWT,
        FRESH_BEARER,
        "fresh.human.jwt",
        "stepup.human.jwt",
        "relay.worker.jwt",
    ] {
        run.omits_credential(credential);
    }
    for request in &run.requests {
        let body = request.body.as_ref();
        let credentials = [
            request.bearer(),
            request.header("CK-Step-Up"),
            body.and_then(|body| body.get("sig_hex"))
                .and_then(Value::as_str),
            body.and_then(|body| body.get("signature"))
                .and_then(Value::as_str),
            body.and_then(|body| body.get("handoff_secret"))
                .and_then(Value::as_str),
        ];
        for credential in credentials.into_iter().flatten() {
            run.omits_credential(credential);
        }
    }
    run
}

fn target_key(label: &str) -> Value {
    let mut row = live_key(OTHER_KEY_ID, label, None);
    let public = public_key([9; 32]);
    row["public_key"] = json!(public);
    row["fingerprint"] = json!(machine::fingerprint(&public).unwrap());
    row
}

fn list_keys(label: &str) -> Value {
    json!([live_key(KEY_ID, "Local computer", None), target_key(label)])
}

fn method_row(method: &str) -> Value {
    json!({"kind": method, "label": "Synthetic method"})
}

fn advertised() -> Step {
    account_methods_step(json!([method_row("email"), method_row("github")]))
        .header("CK-ACCOUNT-FEATURES", "future-feature")
        .header("cK-aCcOuNt-FeAtUrEs", "removals-other")
}

fn discovery(label: &str) -> Vec<Step> {
    let mut steps = token_steps();
    steps.extend([linked_keys_step(list_keys(label)), advertised()]);
    steps
}

#[derive(Clone, Copy)]
struct Impact<'a> {
    scope: &'a str,
    further: &'a [(&'a str, &'a str)],
    warning: bool,
}

const ENTRY: Impact<'static> = Impact {
    scope: "entry",
    further: &[],
    warning: false,
};
const PAIRED: Impact<'static> = Impact {
    scope: "account",
    further: &[("rendezvous", LINKED)],
    warning: false,
};

impl Impact<'_> {
    fn headers(self, step: Step) -> Step {
        let mut step = step
            .header("cK-rEmOvAl-ScOpE", self.scope)
            .header("CK-Removal-Entries", format!("machine:{OTHER_KEY_ID}"));
        if !self.further.is_empty() {
            let entries = self
                .further
                .iter()
                .map(|(roster, id)| format!("{roster}:{id}"))
                .collect::<Vec<_>>();
            step = step.header("ck-removal-entries", entries.join(",\t"));
        }
        if self.warning {
            step = step.header("ck-lasT-approver", "true");
        }
        step
    }

    fn decision(self, state: &str) -> Value {
        let mut entries = vec![json!({"roster":"machine", "device_id":OTHER_KEY_ID})];
        entries.extend(
            self.further
                .iter()
                .map(|(r, id)| json!({"roster":r, "device_id":id})),
        );
        json!({"removal": machine_removal(state), "scope": self.scope, "entries": entries})
    }
}

struct Ceremony {
    handoff: HandoffMode,
    method: &'static str,
    public: Arc<Mutex<Option<String>>>,
    browser: Arc<Mutex<Option<JoinHandle<()>>>>,
    attestation: String,
}

impl Ceremony {
    fn new(method: &'static str, handoff: HandoffMode) -> Self {
        Self {
            handoff,
            method,
            public: Arc::default(),
            browser: Arc::default(),
            attestation: jwt(json!({
                "account": ACCOUNT, "purpose": "step_up", "operation": "machine_revoke_other",
                "aud": "cortexkit-account:step-up:machine_revoke_other",
                "target": {"account": ACCOUNT, "key_id": OTHER_KEY_ID}, "exp": 1,
            })),
        }
    }

    fn start(&self) -> Step {
        let public = Arc::clone(&self.public);
        let browser = Arc::clone(&self.browser);
        let (mode, method) = (self.handoff, self.method);
        Step::new("POST", START, Value::Null).reply_with(move |req| {
            assert!(req.bearer() == Some(WORKER_JWT));
            assert!(req.header("CK-Step-Up").is_none());
            let key = req.body()["ed25519_pubkey_hex"].as_str().unwrap();
            assert_ne!(key, COMPUTER_PUBLIC, "vault key used for sign-in");
            *public.lock().unwrap() = Some(key.to_owned());
            let is_loopback = matches!(mode, HandoffMode::Loopback | HandoffMode::Decline);
            let mut expected = json!({
                "method": method, "ed25519_pubkey_hex": key, "operation": "machine_revoke_other",
                "target": {"account": ACCOUNT, "key_id": OTHER_KEY_ID}, "mutation_body": {},
                "handoff_mode": if is_loopback { "loopback" } else { "paste" },
            });
            if is_loopback {
                let port = u16::try_from(req.body()["loopback_port"].as_u64().unwrap()).unwrap();
                let secret = req.body()["handoff_secret"].as_str().unwrap().to_owned();
                expected["handoff_secret"] = json!(secret);
                expected["loopback_port"] = json!(port);
                *browser.lock().unwrap() = Some(thread::spawn(move || drive_browser(port, &secret, mode)));
            }
            assert!(req.body() == &expected, "wrong one-step start body");
            let open = machine::random_secret();
            let mut body = json!({
                "flow_id": ENROLLMENT_ID, "open_token": open,
                "approval_url": format!("http://{}/v1/machine/enroll?flow_id={ENROLLMENT_ID}&open_token={open}", req.header("host").unwrap()),
                "comparison_phrase": "1234-abcd-ef01", "expires_at_ms": machine::now_ms() + 15_000,
            });
            if !is_loopback {
                body["paste_user_code"] = json!("ABCD-EFGH");
            }
            body
        })
    }

    fn completion(&self, account: &'static str, reply: Value) -> [Step; 2] {
        let public = Arc::clone(&self.public);
        let signing_key = Arc::clone(&self.public);
        let sealed = Arc::new(Mutex::new(None));
        let issued = Arc::clone(&sealed);
        let method = self.method;
        [
            Step::new("POST", COMPLETE_CHALLENGE, Value::Null).reply_with(move |req| {
                assert!(req.bearer().is_none());
                assert!(req.body() == &json!({"flow_id": ENROLLMENT_ID, "completion_code": CODE}), "wrong completion challenge request");
                let public = public.lock().unwrap();
                let fingerprint = machine::fingerprint(public.as_ref().unwrap()).unwrap();
                let payload = json!({
                    "account": account, "purpose": "machine_complete", "flow_id": ENROLLMENT_ID,
                    "key_fingerprint": fingerprint, "completion_code_hash": machine::hash(&[0; 32]),
                    "signed_in_as": {"method": method, "email": "synthetic@example.test", "github_login": null},
                });
                let challenge = format!("{}.{NONCE}", URL_SAFE_NO_PAD.encode(payload.to_string()));
                *issued.lock().unwrap() = Some(challenge.clone());
                json!({"challenge":challenge, "expires_at_ms":machine::now_ms() + 15_000})
            }),
            Step::new("POST", COMPLETE, reply).expect(move |req| {
                assert!(req.bearer().is_none());
                assert!(req.body().as_object().is_some_and(|body| body.len() == 4));
                assert!(req.body()["flow_id"] == ENROLLMENT_ID && req.body()["completion_code"] == CODE);
                let challenge = sealed.lock().unwrap();
                let challenge = challenge.as_deref().unwrap();
                assert!(req.body()["challenge"] == challenge, "wrong sealed challenge");
                let public = signing_key.lock().unwrap();
                let public = public.as_deref().unwrap();
                let fingerprint = machine::fingerprint(public).unwrap();
                let code_hash = machine::hash(&[0; 32]);
                let transcript = format!("cortexkit-machine-complete|v1|account.cortexkit.io|{ACCOUNT}|{ENROLLMENT_ID}|{fingerprint}|{code_hash}|{challenge}");
                verify(transcript.into_bytes(), req.body()["sig_hex"].as_str().unwrap(), public);
            }),
        ]
    }

    fn through_completion(&self, label: &str, impact: Impact<'_>) -> Vec<Step> {
        let mut steps = discovery(label);
        steps.push(impact.headers(self.start()));
        steps.extend(self.completion(ACCOUNT, json!({"attestation": self.attestation})));
        steps
    }

    fn challenge(&self, body: Value) -> Step {
        let attestation = self.attestation.clone();
        Step::new("POST", CHALLENGE, body).expect(move |req| {
            assert!(req.body() == &json!({"target_key_id": OTHER_KEY_ID}));
            assert!(
                req.bearer() == Some(FRESH_BEARER),
                "challenge did not use the renewed bearer"
            );
            assert!(
                req.header("CK-Step-Up") == Some(attestation.as_str()),
                "wrong step-up binding"
            );
        })
    }

    fn finish_browser(&self) {
        if let Some(task) = self.browser.lock().unwrap().take() {
            task.join().unwrap();
        }
    }
}

fn drive_browser(port: u16, secret: &str, mode: HandoffMode) {
    let callback = format!("/machine-enroll/complete?flow={ENROLLMENT_ID}&secret={secret}");
    for bad in [
        format!("{callback}&code={CODE}&error=declined"),
        format!("{callback}&error=declined&error=declined"),
        format!("/machine-enroll/complete?flow={REMOVAL_ID}&secret={secret}&error=declined"),
        format!("/machine-enroll/complete?flow={ENROLLMENT_ID}&secret={CODE}&error=declined"),
    ] {
        assert!(
            browser_get(port, &bad).starts_with("HTTP/1.1 410"),
            "bad hand-back was accepted"
        );
    }
    let decline = mode == HandoffMode::Decline;
    let query = if decline {
        "error=declined".to_owned()
    } else {
        format!("code={CODE}")
    };
    let response = browser_get(port, &format!("{callback}&{query}"));
    assert!(response.starts_with("HTTP/1.1 303"));
    let location = response
        .lines()
        .find_map(|line| line.strip_prefix("Location: "))
        .unwrap();
    assert!(
        location == "/machine-enroll/done",
        "redirect does not have a clean local address"
    );
    let page = browser_get(port, location);
    assert!(page.starts_with("HTTP/1.1 200"));
    for header in ["Cache-Control: no-store", "Referrer-Policy: no-referrer", "Content-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'", "X-Frame-Options: DENY"] {
        assert!(page.contains(header) && response.contains(header), "browser response missing {header}");
    }
    if decline {
        assert!(page.contains("Sign-in cancelled. Nothing was removed. Return to your terminal."));
        assert!(!page.contains("Return to your terminal to check the result."));
    } else {
        assert!(page.contains("Return to your terminal to check the result."));
    }
    assert!(!page.contains(secret) && !page.contains(CODE));
}

fn advice(run: &Run) {
    run.text(&format!("\n{CHECKLIST_UNKNOWN}\n\n{BACKUP}\n"));
    assert_eq!(run.stdout.matches("cloud backup").count(), 1);
    assert_eq!(
        run.requests
            .iter()
            .filter(|r| r.path == "/v1/relay/github/status")
            .count(),
        1
    );
}

fn no_advice(run: &Run) {
    run.omits(CHECKLIST_HEADING);
    run.omits(CHECKLIST_UNKNOWN);
    run.omits("cloud backup");
    assert!(!run
        .requests
        .iter()
        .any(|r| r.path.starts_with("/v1/relay/")));
}

fn decision_steps(
    ceremony: &Ceremony,
    label: &str,
    before: Impact<'_>,
    after: Impact<'_>,
) -> (
    Vec<Step>,
    cortexkit_account_cli::device_transcript::RemovalChallenge,
) {
    // The local values may be in the past: the service decides whether to accept them.
    let challenge = signed_challenge(1);
    let mut steps = ceremony.through_completion(label, before);
    steps.extend(reexchange());
    steps.push(after.headers(ceremony.challenge(serde_json::to_value(&challenge).unwrap())));
    (steps, challenge)
}

fn happy_steps(
    ceremony: &Ceremony,
    label: &str,
    before: Impact<'_>,
    after: Impact<'_>,
    state: &str,
) -> Vec<Step> {
    let (mut steps, challenge) = decision_steps(ceremony, label, before, after);
    steps.push(decision_step(after.decision(state), &challenge));
    steps.extend(relay_look_steps("github", Some(&[KEY_ID])));
    steps
}

#[test]
fn real_terminal_explicit_email_and_paste_use_the_renewed_bearer_and_one_signature() {
    let ceremony = Ceremony::new("email", HandoffMode::Paste);
    let mut steps = discovery(TARGET);
    // At sign-in completion the stand-in stops accepting the initial bearer.
    // Model the service's expiry without waiting for wall-clock time to pass.
    let initial_expired = Arc::new(AtomicBool::new(false));
    let valid_at_start = Arc::clone(&initial_expired);
    steps.push(PAIRED.headers(ceremony.start().expect(move |_| {
        assert!(!valid_at_start.load(Ordering::SeqCst));
    })));
    let attestation = json!({"attestation": ceremony.attestation});
    let [first, complete] = ceremony.completion(ACCOUNT, Value::Null);
    let expires_during_signin = Arc::clone(&initial_expired);
    steps.extend([
        first,
        complete.reply_with(move |_| {
            expires_during_signin.store(true, Ordering::SeqCst);
            attestation.clone()
        }),
    ]);
    steps.extend(reexchange());
    let challenge = signed_challenge(1);
    let body = serde_json::to_value(&challenge).unwrap();
    steps.push(
        PAIRED.headers(ceremony.challenge(Value::Null).reply_with(move |req| {
            assert!(initial_expired.load(Ordering::SeqCst));
            assert!(
                req.bearer() != Some(WORKER_JWT),
                "removal challenge used the expired bearer"
            );
            body.clone()
        })),
    );
    steps.push(decision_step(PAIRED.decision("retiring"), &challenge));
    steps.extend(relay_look_steps("github", Some(&[KEY_ID])));
    let run = run_cli(
        steps,
        &[TARGET, "--method", "email"],
        Input::Pty,
        ceremony.handoff,
        &format!("{CODE}\n"),
    );
    run.success(true);
    run.counts(1, [1, 1, 1, 1, 1, 0, 0]);
    assert_eq!(run.signatures, 1);
    let account_audience_exchanges = run
        .requests
        .iter()
        .filter(|req| req.path == "/v1/machine/token" && req.body()["aud"] == "cortexkit-account")
        .count();
    assert_eq!(account_audience_exchanges, 2);
    let scope = run
        .stdout
        .find("This removes Build server from your account and from Connected Devices.")
        .unwrap();
    let link = run.stdout.find("/v1/machine/enroll?").unwrap();
    assert!(scope < link, "scope must be shown before the approval link");
    run.text("Build server is removed from your account and from Connected Devices.");
    run.text(FINAL);
    advice(&run);
}

#[test]
fn loopback_display_rejects_bad_handbacks_then_finishes_or_declines_in_the_browser() {
    for mode in [HandoffMode::Loopback, HandoffMode::Decline] {
        let ceremony = Ceremony::new("email", mode);
        let decline = mode == HandoffMode::Decline;
        let steps = if decline {
            let mut steps = discovery(TARGET);
            steps.push(PAIRED.headers(ceremony.start()));
            steps
        } else {
            happy_steps(&ceremony, TARGET, PAIRED, PAIRED, "removed")
        };
        let run = run_cli(
            steps,
            &[OTHER_KEY_ID, "--method", "email"],
            Input::Pipe,
            mode,
            "",
        );
        ceremony.finish_browser();
        run.success(!decline);
        if decline {
            run.counts(1, [1, 0, 0, 0, 0, 0, 0]);
            run.text("The sign-in was cancelled in the browser. Nothing was removed.");
            run.omits("Ctrl-C");
            no_advice(&run);
        } else {
            run.counts(1, [1, 1, 1, 1, 1, 0, 0]);
            run.text("Build server is removed from your account and from Connected Devices.");
            run.omits(FINAL);
            advice(&run);
        }
        assert_eq!(run.signatures, usize::from(!decline));
    }
}

#[test]
fn blank_or_missing_paste_code_stops_before_completion() {
    for answer in ["\n", ""] {
        let mode = if cfg!(target_os = "linux") {
            HandoffMode::Headless
        } else {
            HandoffMode::Paste
        };
        let ceremony = Ceremony::new("email", mode);
        let mut steps = discovery(TARGET);
        steps.push(PAIRED.headers(ceremony.start()));
        let run = run_cli(
            steps,
            &[TARGET, "--method", "email"],
            Input::Pipe,
            mode,
            answer,
        );
        run.success(false);
        run.counts(1, [1, 0, 0, 0, 0, 0, 0]);
        run.text("Sign-in stopped. No completion code was sent.");
        run.text("Nothing was removed.");
        run.text("/v1/machine/enroll?");
        assert_eq!(run.signatures, 0);
    }
}
