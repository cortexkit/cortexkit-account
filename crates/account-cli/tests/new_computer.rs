//! `ck account login --pair --json --new` through the real program: a stand-in for the account
//! service also plays the device that scans the code, and a stand-in for Connected Devices plays
//! the exchange. Both keep a state, and the service moves the program's clock, so nothing waits.

#![cfg(feature = "test-seam")]

#[path = "new_computer/guards.rs"]
mod guards;
#[path = "new_computer/leave.rs"]
mod leave;
#[path = "new_computer/recorded.rs"]
mod recorded;
mod support;

use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use cortexkit_account_cli::{
    enrollment_state::{self, PairPending, Pending},
    machine::{self, hex, Machine},
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use support::{
    add_service::{AddService, Plan, Says, Scan, Service, Then, MACHINE_KEY},
    platform,
};
use zeroize::Zeroizing;

const ACCOUNT: &str = "01K00000000000000000000080";
const OTHER_ACCOUNT: &str = "01K00000000000000000000081";
const EARLIER: &str = "01K000000000000000000000E1";
const KEY_ID: &str = "signing:ck-account-machine:1";
const NAME: &str = "Test Mac";
const SEED: [u8; 32] = [0x91; 32];
const X25519: &str = "d2ca53ca4103b5ec28e2e291cdc1ec2bfad45e56986acc4574dcc6223e233c01";
const ED25519: &str = "c6d0c796bb4c3c923615f8dc85e6fc35149eb6b1317de523d3a5085584f5c109";
const WORKS_AT: u64 = 1_798_740_900_000;

fn plan() -> Plan {
    Plan {
        find: "4711",
        expires_at_ms: 1_798_740_600_000,
        scan: Scan::Right,
        says: Says::Yes,
        then: Then::Approves(0),
        account: ACCOUNT.into(),
        works_at_ms: 1_798_740_300_000,
        waits: false,
    }
}

fn from_another_network() -> Plan {
    Plan {
        works_at_ms: WORKS_AT,
        waits: true,
        ..plan()
    }
}

fn second() -> Plan {
    Plan {
        find: "9022",
        expires_at_ms: 1_798_741_200_000,
        ..plan()
    }
}

fn third() -> Plan {
    Plan {
        find: "3350",
        expires_at_ms: 1_798_741_800_000,
        ..plan()
    }
}

fn qr(find: &str, sample: &str) -> String {
    format!("https://cortexkit.io/add#{find}.{sample:A<43}")
}

struct Setup {
    dir: tempfile::TempDir,
    vault: PathBuf,
    service: AddService,
    codes: Value,
}

impl Setup {
    fn new(plans: Vec<Plan>) -> Self {
        Self::at(AddService::new(service(plans)))
    }

    fn at(service: AddService) -> Self {
        let dir = platform::tempdir();
        let public = hex(SigningKey::from_bytes(&SEED).verifying_key().as_bytes());
        let codes = json!({
            "name": NAME, "machine_key_id": KEY_ID, "machine_public_key": public,
            "account": ACCOUNT, "by": "iPhone", "works_with": ["mac-studio", "server"],
            "waits_until_ms": null,
            "screen": {
                "4711": {"digits": "471183025519", "qr": qr("4711", "SAMPLE1NOTAREALCODE")},
                "9022": {"digits": "902214476038", "qr": qr("9022", "SAMPLE2NOTAREALCODE")},
                "3350": {"digits": "335071964482", "qr": qr("3350", "SAMPLE3NOTAREALCODE")},
            },
            "material": {"x25519_pubkey_hex": X25519, "ed25519_pubkey_hex": ED25519,
                "platform": machine::build_platform(), "capabilities": ["device-approval-v1"],
                "rendezvous_url": service.base},
        });
        let setup = Self {
            vault: platform::vault_path(dir.path()),
            dir,
            service,
            codes,
        };
        setup.configure();
        setup
    }

    fn configure(&self) {
        let config = json!({"mode": "pair-login", "seed": hex(&SEED), "codes": self.codes});
        platform::native_vault(self.dir.path(), config);
    }

    fn with(mut self, member: &str, value: Value) -> Self {
        self.set(member, value);
        self
    }

    fn set(&mut self, member: &str, value: Value) {
        self.codes[member] = value;
        self.configure();
    }

    fn state(&self, name: &str) -> PathBuf {
        self.dir.path().join("cortexkit/account").join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
        command
            .args(["--base-url", &self.service.base])
            .args(args)
            .env(platform::STATE_ENV, self.dir.path())
            .env("CK_AUTH_BIN", &self.vault)
            .env("CK_BIN", &self.vault)
            .env("CK_ACCOUNT_TEST_SYSTEM_NAME", NAME)
            .env("CK_ACCOUNT_TEST_CLOCK", "moved by the service")
            .env("CK_ACCOUNT_TEST_WAIT_LOG", self.dir.path().join("waits"));
        command
    }

    fn run(&self, args: &[&str]) -> Ran {
        let output = finished(
            self.command(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        Ran {
            code: output.status.code(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }

    fn new_computer(&self) -> Ran {
        self.run(&NEW)
    }

    fn start(&self) -> Running {
        Running::start(self.command(&NEW).stdin(Stdio::piped()))
    }

    /// Every step that Connected Devices was asked for: its name, arguments and input.
    fn steps(&self) -> Vec<Value> {
        fs::read_to_string(self.dir.path().join("cd-calls.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn count(&self, step: &str) -> usize {
        self.steps()
            .iter()
            .filter(|call| call["args"][0] == step)
            .count()
    }

    fn public(&self) -> String {
        self.codes["machine_public_key"].as_str().unwrap().into()
    }

    /// This computer's account key works in `account` already.
    fn has_key_in(&self, account: &str) {
        fs::write(
            self.dir.path().join("key-present"),
            json!([KEY_ID]).to_string(),
        )
        .unwrap();
        self.machine(account, Some(MACHINE_KEY));
        self.service
            .with(|service| service.key_of = Some(account.into()));
    }

    fn machine(&self, account: &str, key_id: Option<&str>) {
        Machine {
            account: account.into(),
            key_id: key_id.map(str::to_owned),
            public_key_hex: self.public(),
            label: NAME.into(),
            vault_key_id: Some(KEY_ID.into()),
            enrollment_jti: None,
            signin_method: Some("google".into()),
        }
        .save(&self.state("machine.json"))
        .unwrap();
    }

    fn connected_devices(&self, state: Value) {
        fs::write(self.dir.path().join("cd-state.json"), state.to_string()).unwrap();
    }

    /// Both halves are in the account, connected with nothing.
    fn is_in(&self, account: &str) {
        self.has_key_in(account);
        self.connected_devices(json!({"starts": 0, "live": [], "accepted": false,
            "joined": {"request": EARLIER, "account": account}}));
    }

    /// A sign-in of this computer that the service has in `state`.
    fn has_signed_in(&self, state: &str) {
        fs::write(
            self.dir.path().join("key-present"),
            json!([KEY_ID]).to_string(),
        )
        .unwrap();
        self.machine(ACCOUNT, None);
        let fingerprint =
            cortexkit_account_cli::device_transcript::PairApprovalFingerprint::from_public_keys_hex(
                &self.public(),
                X25519,
                ED25519,
            )
            .unwrap()
            .to_hex();
        let view = json!({"enrollment_id": EARLIER, "account": ACCOUNT, "roster": "pair",
            "device_id": X25519, "fingerprint": fingerprint, "ed25519_pubkey_hex": ED25519,
            "x25519_pubkey_hex": X25519,
            "machine": {"key_id": MACHINE_KEY, "ed25519_pubkey_hex": self.public()},
            "device_name": NAME, "platform": machine::build_platform(), "signin_method": "google",
            "created_at_ms": "1900000000000", "activate_after_ms": "1900172800000",
            "state": state, "state_version": "1", "installation_acknowledged": false,
            "access_ready": false, "automatic_hold": null, "predecessor": null,
            "projection_failure": null});
        let mut handed_over = view.clone();
        handed_over["state"] = json!("pending");
        let handoff = json!({"status": "pending", "enrollment": handed_over,
            "device_enrollment_token": "earlier-token",
            "challenge_id": "01K000000000000000000000C9"});
        enrollment_state::save(
            &self.state("enrollment.json"),
            &Pending {
                service_origin: Some(self.service.base.clone()),
                loaded: None,
                write_id: None,
                account: ACCOUNT.into(),
                device_id: EARLIER.into(),
                target_machine_key_id: Some(MACHINE_KEY.into()),
                ed25519_pubkey_hex: self.public(),
                approval_fingerprint: fingerprint,
                enrollment_token: Zeroizing::new("earlier-machine-token".into()),
                token_expires_at_ms: Some(
                    machine::now_ms()
                        + cortexkit_account_cli::approval::ENROLLMENT_TOKEN_LIFETIME_MS,
                ),
                pair: Some(PairPending {
                    x25519_pubkey_hex: X25519.into(),
                    ed25519_pubkey_hex: ED25519.into(),
                    handoff: Some(Zeroizing::new(handoff.to_string())),
                    vault_collected: false,
                    collect_sent: false,
                    collected_key_id: None,
                    registration_id: None,
                }),
            },
        )
        .unwrap();
        self.service.with(|service| service.earlier = Some(view));
    }

    /// The run is saved, so that the next one goes on with it.
    fn has_run(&self) -> bool {
        let Ok(bytes) = fs::read(self.state("enrollment.json")) else {
            return false;
        };
        let saved: Value = serde_json::from_slice(&bytes).unwrap();
        saved["new_computer"]["request"].is_string()
    }

    fn keeps_nothing(&self) -> bool {
        !self.has_run() && !self.state("new-computer.json").exists()
    }

    /// How often Connected Devices was told that the request is over.
    fn told_the_end(&self) -> usize {
        let steps = self.steps();
        let ended = |call: &&Value| call["args"][0] == "new-stop" && call["input"]["ended"] == true;
        steps.iter().filter(ended).count()
    }

    /// The one line of `login --finish`.
    fn finish(&self) -> Value {
        self.finish_with(&[])
    }

    fn finish_with(&self, env: &[(&str, &str)]) -> Value {
        let mut command = self.command(&["login", "--finish"]);
        for (name, value) in env {
            command.env(name, value);
        }
        let output = command.stdin(Stdio::null()).output().unwrap();
        assert!(output.stderr.is_empty(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(stdout.lines().count(), 1, "{stdout}");
        let line: Value = serde_json::from_str(&stdout).unwrap();
        let failed = i32::from(line["state"] == "failed");
        assert_eq!(output.status.code(), Some(failed), "{stdout}");
        line
    }

    /// Ends the program after its last message left, before it hears of an approval.
    fn is_interrupted(&self) {
        self.service.with(|service| {
            service.hangs = Some(Box::new(|route, request| {
                route == "GET /v1/adds/:id"
                    && request.query.as_deref().unwrap().starts_with("after=4")
            }));
        });
        let asked = || {
            self.service.with(|service| {
                let last = |(_, request): &(String, support::standin::Request)| {
                    let query = request.query.as_deref();
                    query.is_some_and(|query| query.starts_with("after=4"))
                };
                service.seen.iter().any(last)
            })
        };
        let running = self.start();
        running.expect_all(&["add", "taken"]);
        wait_until("the question after the last message", asked);
        running.kill();
        self.service.with(|service| service.hangs = None);
        assert!(self.has_run());
    }

    fn has_joined(&self) -> bool {
        Machine::load(&self.state("machine.json"))
            .is_ok_and(|own| own.key_id.as_deref() == Some(MACHINE_KEY))
    }
}

const NEW: [&str; 4] = ["login", "--pair", "--json", "--new"];
const ACCEPT: [&str; 3] = ["devices", "accept", "--json"];
const RESUME: [&str; 3] = ["login", "--pair", "--resume"];

fn service(plans: Vec<Plan>) -> Service {
    let mut service = Service::new(plans);
    service.machine_public = hex(SigningKey::from_bytes(&SEED).verifying_key().as_bytes());
    service.x25519 = X25519.into();
    service.ed25519 = ED25519.into();
    service.name = NAME.into();
    service
}

struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Ran {
    fn lines(&self) -> Vec<Value> {
        self.stdout
            .lines()
            .map(|line| serde_json::from_str(line).unwrap_or_else(|_| panic!("{line}")))
            .collect()
    }

    fn events(&self) -> Vec<String> {
        let name = |line: &Value| line["event"].as_str().unwrap().to_owned();
        self.lines().iter().map(name).collect()
    }

    fn refused(&self) -> Value {
        let last = self.lines().pop().expect("a last line");
        assert_eq!(last["event"], "refused", "{} {}", self.stdout, self.stderr);
        last
    }

    #[track_caller]
    fn is(&self, events: &[&str], code: i32) {
        assert_eq!(self.events(), events, "{}{}", self.stdout, self.stderr);
        assert_eq!(self.code, Some(code), "{}{}", self.stdout, self.stderr);
    }
}

/// What the program printed. One that never ends is stopped and fails the test.
fn finished(mut child: Child) -> Output {
    fn read(mut pipe: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes).unwrap();
            bytes
        })
    }
    let stdout = read(child.stdout.take().unwrap());
    let stderr = read(child.stderr.take().unwrap());
    let status = ended(&mut child);
    Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

fn ended(child: &mut Child) -> std::process::ExitStatus {
    let give_up = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= give_up {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the program never ended");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// A run that something ends from outside.
struct Running {
    child: Child,
    lines: mpsc::Receiver<String>,
}

impl Running {
    fn start(command: &mut Command) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (send, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in stdout.lines() {
                if send.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        Self { child, lines }
    }

    #[track_caller]
    fn expect(&self, event: &str) {
        let line = self.lines.recv_timeout(Duration::from_secs(60));
        let line = line.unwrap_or_else(|_| panic!("no line {event}"));
        let line: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(line["event"], event);
    }

    #[track_caller]
    fn expect_all(&self, events: &[&str]) {
        for event in events {
            self.expect(event);
        }
    }

    fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[track_caller]
fn wait_until(what: &str, mut is_so: impl FnMut() -> bool) {
    let give_up = Instant::now() + Duration::from_secs(60);
    while !is_so() {
        assert!(Instant::now() < give_up, "never happened: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/login-pair-new-computer-v1"
);

#[track_caller]
fn is_recorded(ran: &Ran, name: &str) {
    let recorded = fs::read_to_string(Path::new(FIXTURE).join(format!("{name}.jsonl"))).unwrap();
    assert_eq!(ran.stdout, recorded, "{name}: {}", ran.stderr);
}

// ---- The recorded runs ----

#[test]
fn every_recorded_run_is_what_the_program_prints() {
    let alone = |setup: Setup| {
        let ran = setup.new_computer();
        (setup, ran)
    };
    let one = |plan: Plan| Setup::new(vec![plan]);
    let only_studio = || json!(["mac-studio"]);

    let (_, ran) = alone(one(plan()));
    is_recorded(&ran, "scan-same-network");

    let (_, ran) = alone(one(from_another_network()).with("works_with", only_studio()));
    is_recorded(&ran, "scan-other-network");

    let (_, ran) = alone(one(plan()).with("works_with", json!([])));
    is_recorded(&ran, "first-computer-with-a-phone");

    let nobody = Plan {
        scan: Scan::Nobody,
        ..plan()
    };
    let wrong = Plan {
        scan: Scan::Wrong,
        ..second()
    };
    let (_, ran) = alone(
        Setup::new(vec![nobody, wrong, third()])
            .with("works_with", only_studio())
            .with("by", json!("Alfonso on mac-studio")),
    );
    is_recorded(&ran, "codes-run-out-and-one-wrong-guess");

    let (_, ran) = alone(one(plan()).with("confirm", json!("yes")));
    is_recorded(&ran, "not-a-fresh-computer");

    // At a stricter safety level the vault asks, too, before it makes the key.
    let (_, ran) = alone(one(plan()).with("terminal_widening", json!("approve")));
    is_recorded(&ran, "not-a-fresh-computer");
    let (_, ran) = alone(one(plan()).with("terminal_widening", json!("allowed")));
    is_recorded(&ran, "scan-same-network");

    let (setup, ran) = alone(one(plan()).with("confirm", json!("no")));
    is_recorded(&ran, "not-confirmed");
    assert_eq!(setup.service.count("POST /v1/adds"), 0);

    let (_, ran) = alone(one(Plan {
        says: Says::No,
        ..plan()
    }));
    is_recorded(&ran, "person-says-no");

    let used_up = Plan {
        scan: Scan::Wrong,
        expires_at_ms: 1_798_746_000_000,
        ..plan()
    };
    let screen = json!({"4711": {"digits": "471183025519",
        "qr": qr("4711", "SAMPLE10NOTAREALCODE")}});
    let (_, ran) = alone(
        one(used_up)
            .with("too_many_after", json!(1))
            .with("screen", screen),
    );
    is_recorded(&ran, "too-many-codes");

    let setup = Setup::new(vec![]);
    setup.has_key_in(OTHER_ACCOUNT);
    setup
        .service
        .with(|service| service.account_name = json!("old@example.com"));
    is_recorded(&setup.new_computer(), "in-another-account");

    let setup = Setup::new(vec![]).with(
        "start_refusal",
        json!({"code": "already_connected", "detail": {"account_id": ACCOUNT}}),
    );
    setup.is_in(ACCOUNT);
    is_recorded(&setup.new_computer(), "already-added");

    let setup = one(plan());
    setup.is_in(ACCOUNT);
    is_recorded(
        &setup.new_computer(),
        "in-the-account-but-connected-with-nothing",
    );
    assert!(!setup.service.with(|service| service.has_joined()));

    let (_, ran) = alone(Setup::new(vec![]).with("unknown_step", json!("new-start")));
    is_recorded(&ran, "old-parts");

    let late = Plan {
        then: Then::Approves(1),
        ..plan()
    };
    let (_, ran) = alone(one(late));
    is_recorded(&ran, "phone-put-away-after-yes");

    // The run ends while it joins, so the computer knows already that it's in the account.
    let setup = one(plan());
    setup.service.with(|service| {
        service.hangs = Some(Box::new(|route, _| {
            route == "POST /v1/device/pair/challenge"
        }));
    });
    let running = setup.start();
    running.expect_all(&["add", "taken", "added"]);
    running.kill();
    setup.service.with(|service| service.hangs = None);
    is_recorded(&setup.new_computer(), "ended-after-added-then-called-again");
    assert!(setup.has_joined());

    let setup = one(plan());
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    is_recorded(
        &setup.new_computer(),
        "setup-closed-before-continue-then-called-again",
    );
    is_recorded(&setup.run(&ACCEPT), "continue-pressed");
    // The same call again gives the same.
    is_recorded(&setup.run(&ACCEPT), "continue-pressed");

    let mut setup = one(plan());
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    setup.set("off", json!(["server"]));
    is_recorded(&setup.run(&ACCEPT), "continue-pressed-one-is-off");

    let mut setup = one(plan());
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    setup.set("over", json!(true));
    is_recorded(&setup.run(&ACCEPT), "continue-pressed-too-late");
    assert!(setup.keeps_nothing());

    let setup = one(from_another_network())
        .with("works_with", only_studio())
        .with("waits_until_ms", json!(WORKS_AT));
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    is_recorded(
        &setup.run(&ACCEPT),
        "continue-pressed-within-the-ten-minutes",
    );
}

/// The readers of these files compare their own copies with the list.
#[test]
fn the_recorded_runs_match_their_checksums() {
    let sums = fs::read_to_string(Path::new(FIXTURE).join("SHA256SUMS")).unwrap();
    let mut listed: Vec<String> = Vec::new();
    for line in sums.lines() {
        let (sum, name) = line.split_once("  ").unwrap();
        let bytes = fs::read(Path::new(FIXTURE).join(name)).unwrap();
        assert_eq!(machine::hash(&bytes), sum, "{name}");
        listed.push(name.into());
    }
    let mut files: Vec<String> = fs::read_dir(FIXTURE)
        .unwrap()
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "SHA256SUMS")
        .collect();
    files.sort();
    listed.sort();
    assert_eq!(files, listed);
}

// ---- The code ----

#[test]
fn a_wrong_guess_gets_a_new_code_with_new_secrets() {
    let wrong = Plan {
        scan: Scan::Wrong,
        ..plan()
    };
    let setup = Setup::new(vec![wrong, second()]);
    setup
        .new_computer()
        .is(&["add", "add", "taken", "added", "done"], 0);
    setup.service.with(|service| {
        let [(first, one), (next, two)] = &service.adds[..] else {
            panic!("two requests");
        };
        assert_ne!(first, next);
        assert_ne!(one["secret_sha256"], two["secret_sha256"]);
        assert_ne!(one["m0"], two["m0"]);
        assert!(service.is_withdrawn(0));
    });
}

/// The person who typed the wrong digits learns it only from the end of the request.
#[test]
fn a_wrong_code_ends_the_old_request_before_the_new_one_is_made() {
    const DELETE: &str = "DELETE /v1/adds/:id";
    let wrong = || {
        let wrong = Plan {
            scan: Scan::Wrong,
            ..plan()
        };
        Setup::new(vec![wrong, second()])
    };
    let new_code = &["add", "add", "taken", "added", "done"];
    let is_in_order = |setup: &Setup| {
        let routes = setup.service.routes();
        let deleted = routes.iter().position(|route| route == DELETE).unwrap();
        let asked = |route: &&String| *route == "POST /v1/adds";
        assert_eq!(routes[..deleted].iter().filter(asked).count(), 1);
        assert_eq!(routes[deleted..].iter().filter(asked).count(), 1);
    };
    let setup = wrong();
    setup.new_computer().is(new_code, 0);
    is_in_order(&setup);
    assert!(setup.service.with(|service| service.is_withdrawn(0)));

    // Without an answer, or if the request is gone already, the new code comes all the same.
    for (status, code) in [(404, "add_not_found"), (503, "add_busy")] {
        let setup = wrong();
        setup.service.with(|service| {
            let refusal = (status, json!({"error": code}));
            service.refusals.insert(DELETE, vec![refusal]);
        });
        setup.new_computer().is(new_code, 0);
        is_in_order(&setup);
    }
    let setup = wrong();
    setup.service.with(|service| service.lost = vec![DELETE; 3]);
    setup.new_computer().is(new_code, 0);
    is_in_order(&setup);
    let setup = wrong();
    setup.service.with(|service| {
        service.hangs = Some(Box::new(|route, _| route == DELETE));
    });
    let started = Instant::now();
    setup.new_computer().is(new_code, 0);
    is_in_order(&setup);
    assert!(started.elapsed() < Duration::from_secs(25));
}

#[test]
fn a_new_code_is_on_the_screen_before_the_old_one_runs_out() {
    let nobody = |plan: Plan| Plan {
        scan: Scan::Nobody,
        ..plan
    };
    let setup = Setup::new(vec![nobody(plan()), second()]);
    setup
        .new_computer()
        .is(&["add", "add", "taken", "added", "done"], 0);
    let opened = setup.service.with(|service| service.opened_at());
    let lived = opened[1] - opened[0];
    assert!((580_000..600_000).contains(&lived), "{lived}");
    assert!(setup.service.with(|service| service.is_withdrawn(0)));
    // The old one goes only after the new one is there.
    let routes = setup.service.routes();
    let at = |route: &str, nth: usize| {
        let mut found = routes.iter().enumerate().filter(|(_, seen)| *seen == route);
        found.nth(nth).unwrap().0
    };
    assert!(at("POST /v1/adds", 1) < at("DELETE /v1/adds/:id", 0));
}

#[test]
fn a_code_that_a_device_has_taken_is_not_replaced_early() {
    let silent = Plan {
        scan: Scan::Silent,
        ..plan()
    };
    let setup = Setup::new(vec![silent, second()]);
    setup
        .new_computer()
        .is(&["add", "add", "taken", "added", "done"], 0);
    let opened = setup.service.with(|service| service.opened_at());
    assert!(opened[1] - opened[0] >= 600_000);
}

#[test]
fn an_end_without_the_persons_answer_is_a_no_only_after_the_code_was_taken() {
    let declines = Plan {
        says: Says::Declines,
        ..plan()
    };
    let setup = Setup::new(vec![declines]);
    let ran = setup.new_computer();
    ran.is(&["add", "taken", "refused"], 3);
    assert_eq!(ran.refused()["code"], "not_added");
}

fn localhost_has_both(base: &str) -> bool {
    use std::net::ToSocketAddrs;
    let host = base.strip_prefix("http://").unwrap();
    let found: Vec<_> = host.to_socket_addrs().unwrap().collect();
    found.iter().any(|one| one.is_ipv4()) && found.iter().any(|one| one.is_ipv6())
}

#[test]
fn the_service_sees_both_addresses_of_the_computer() {
    let Some(service) = AddService::over_both_protocols(service(vec![plan()])) else {
        eprintln!("this computer has no IPv6 loopback, so there is nothing to check");
        return;
    };
    let setup = Setup::at(service);
    if !localhost_has_both(&setup.service.base) {
        eprintln!("localhost has only one address here, so there is nothing to check");
        return;
    }
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    setup.service.with(|service| {
        let peer = |route: &str| {
            let found = service.peers.iter().find(|(seen, _)| seen == route);
            found.map(|(_, peer)| peer.is_ipv4())
        };
        let other = peer("POST /v1/adds/:id/address").expect("the second address is sent");
        assert_ne!(peer("POST /v1/adds").unwrap(), other);
    });
}

/// The address is only a help, so a service that never answers it holds nothing up.
#[test]
fn an_address_call_without_an_answer_holds_nothing_up() {
    let Some(service) = AddService::over_both_protocols(service(vec![plan()])) else {
        return;
    };
    let setup = Setup::at(service);
    setup.service.with(|service| {
        service.hangs = Some(Box::new(|route, _| route.ends_with("/address")));
    });
    let running = setup.start();
    running.expect_all(&["add", "taken", "added", "done"]);
}

#[test]
fn a_connected_devices_that_still_starts_is_waited_for() {
    let setup = Setup::new(vec![plan()]).with("not_ready", json!(3));
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    let setup = Setup::new(vec![]).with("not_ready", json!(1000));
    let refused = setup.new_computer();
    refused.is(&["refused"], 4);
    assert_eq!(refused.refused()["code"], "connected_devices_unavailable");
    assert_eq!(
        setup.count("status"),
        21,
        "every three seconds for a minute"
    );
}

// ---- The end of the program ----

#[cfg(unix)]
fn signal(running: &mut Running, signal: i32) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    unsafe { libc::kill(running.child.id() as libc::pid_t, signal) };
    ended(&mut running.child).signal()
}

fn nobody_scans() -> Setup {
    let setup = Setup::new(vec![plan()]);
    setup.service.with(|service| {
        service.hangs = Some(Box::new(|route, _| route == "GET /v1/adds/:id"));
    });
    setup
}

#[track_caller]
fn nothing_is_left(setup: &Setup) {
    assert!(setup.service.with(|service| service.is_withdrawn(0)));
    assert_eq!(setup.count("new-stop"), 1);
    assert_eq!(setup.told_the_end(), 0);
    assert!(setup.keeps_nothing());
    assert!(!setup.state("machine.json").exists());
}

#[cfg(unix)]
#[test]
fn a_signal_before_the_last_message_leaves_nothing() {
    for number in [libc::SIGTERM, libc::SIGINT] {
        let setup = nobody_scans();
        let mut running = setup.start();
        running.expect("add");
        assert_eq!(signal(&mut running, number), Some(number));
        nothing_is_left(&setup);
    }
}

#[test]
fn closing_the_input_ends_the_run_and_leaves_nothing() {
    let setup = nobody_scans();
    let mut running = setup.start();
    running.expect("add");
    drop(running.child.stdin.take());
    assert_eq!(ended(&mut running.child).code(), Some(0));
    nothing_is_left(&setup);
}

#[cfg(unix)]
#[test]
fn a_reader_that_goes_away_ends_the_run_and_leaves_nothing() {
    let setup = nobody_scans();
    let mut child = setup
        .command(&NEW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    stdout.read_line(&mut line).unwrap();
    assert!(line.contains("\"add\""));
    drop(stdout);
    assert_eq!(ended(&mut child).code(), Some(1));
    nothing_is_left(&setup);
}

#[cfg(unix)]
#[test]
fn a_signal_while_the_person_is_asked_ends_the_run_at_once() {
    let setup = Setup::new(vec![]).with("hang_at_start", json!(true));
    let mut running = setup.start();
    wait_until("the question", || setup.dir.path().join("hangs").exists());
    let asked = Instant::now();
    assert_eq!(signal(&mut running, libc::SIGTERM), Some(libc::SIGTERM));
    assert!(asked.elapsed() < Duration::from_secs(20));
    assert_eq!(setup.count("new-stop"), 1);
    assert!(setup.keeps_nothing());
}

/// The device can approve from the last message on, so the run has to be found again.
#[cfg(unix)]
#[test]
fn a_signal_after_the_last_message_keeps_the_run() {
    let setup = Setup::new(vec![plan()]);
    setup.service.with(|service| {
        service.hangs = Some(Box::new(|route, request| {
            route == "GET /v1/adds/:id" && request.query.as_deref().unwrap().starts_with("after=4")
        }));
    });
    let mut running = setup.start();
    running.expect_all(&["add", "taken"]);
    wait_until("the last message", || {
        setup.service.count("POST /v1/adds/:id/messages") == 2
    });
    wait_until("the question after it", || {
        setup.service.count("GET /v1/adds/:id") >= 3
    });
    assert_eq!(signal(&mut running, libc::SIGTERM), Some(libc::SIGTERM));
    platform::assert_private_file(&setup.state("enrollment.json"));
    assert!(setup.has_run());
    assert_eq!(setup.service.count("DELETE /v1/adds/:id"), 0);
    assert_eq!(setup.count("new-stop"), 0);
}

// ---- Going on ----

#[test]
fn a_crash_after_the_last_message_and_an_approval_meanwhile_end_in_a_joined_computer() {
    let setup = Setup::new(vec![plan()]);
    setup.service.with(|service| {
        service.hangs = Some(Box::new(|route, request| {
            route == "GET /v1/adds/:id" && request.query.as_deref().unwrap().starts_with("after=4")
        }));
    });
    let running = setup.start();
    running.expect_all(&["add", "taken"]);
    wait_until("the question after the last message", || {
        setup.service.count("GET /v1/adds/:id") >= 3
    });
    running.kill();
    setup.service.with(|service| service.hangs = None);
    setup.new_computer().is(&["resumed", "added", "done"], 0);
    assert!(setup.has_joined());
    assert_eq!(setup.service.count("POST /v1/adds"), 1);
}

/// The file is written before the last message leaves, so that message can be missing.
#[test]
fn a_last_message_that_never_left_is_sent_by_the_next_run() {
    let setup = Setup::new(vec![plan()]);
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
    assert!(setup.has_run(), "saved before the last message");
    running.kill();
    setup.service.with(|service| service.hangs = None);
    setup.new_computer().is(&["resumed", "added", "done"], 0);
    let sent = setup.service.bodies("POST /v1/adds/:id/messages");
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[1], sent[2], "the same bytes");
}

#[test]
fn a_request_that_ends_without_an_approval_gives_a_new_code() {
    let never = Plan {
        then: Then::NeverApproves,
        ..plan()
    };
    let setup = Setup::new(vec![never, second()]);
    let ran = setup.new_computer();
    ran.is(
        &["add", "taken", "waiting", "add", "taken", "added", "done"],
        0,
    );
    assert_eq!(ran.lines()[2]["for"], "device");
    let opened = setup.service.with(|service| service.opened_at());
    assert!(opened[1] - opened[0] >= 600_000, "the service ends it");
}

#[test]
fn a_no_or_a_withdrawal_after_the_last_message_forgets_the_run() {
    for (then, message) in [
        (
            Then::Declines,
            "This computer wasn't added. You can try again.",
        ),
        (Then::TakenBack, TAKEN_BACK),
    ] {
        let setup = Setup::new(vec![Plan { then, ..plan() }]);
        let ran = setup.new_computer();
        ran.is(&["add", "taken", "refused"], 3);
        assert_eq!(ran.refused()["code"], "not_added");
        assert_eq!(ran.refused()["message"], message);
        assert_eq!(setup.told_the_end(), 1);
        assert!(setup.keeps_nothing());
        assert!(!setup.has_joined());
    }
}

const TAKEN_BACK: &str =
    "This computer was taken out of your account again before it was ready. You can try again.";

#[test]
fn an_approval_for_another_account_joins_nothing() {
    let other = Plan {
        account: OTHER_ACCOUNT.into(),
        ..plan()
    };
    let setup = Setup::new(vec![other]);
    let ran = setup.new_computer();
    ran.is(&["add", "taken", "refused"], 3);
    assert_eq!(ran.refused()["code"], "account_mismatch");
    setup.service.with(|service| {
        assert!(!service.has_joined());
        assert!(service.is_withdrawn(0));
    });
    assert_eq!(setup.service.count("POST /v1/device/pair/challenge"), 0);
    assert!(setup.keeps_nothing());
    assert!(!setup.state("machine.json").exists());
}

// ---- Another network ----

#[test]
fn after_ten_minutes_the_background_finishes_and_not_before() {
    let setup = Setup::new(vec![from_another_network()]);
    let ran = setup.new_computer();
    ran.is(&["add", "taken", "added", "done"], 0);
    assert_eq!(ran.lines()[3]["waits_until_ms"], WORKS_AT);
    assert!(!setup.has_joined());

    // Too early, also if the clock of this computer says otherwise.
    let early = finished(
        setup
            .command(&RESUME)
            .env("CK_ACCOUNT_TEST_NOW_MS", (WORKS_AT * 2).to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    assert_eq!(early.status.code(), Some(4));
    assert!(early.stdout.is_empty());
    assert!(!setup.has_joined());
    assert_eq!(setup.service.count("POST /v1/device/pair/challenge"), 0);
    assert!(setup.has_run());

    setup.service.with(|service| service.time_has_come());
    let ran = setup.run(&RESUME);
    assert_eq!(ran.code, Some(0), "{}{}", ran.stdout, ran.stderr);
    assert!(ran.stderr.is_empty(), "{}", ran.stderr);
    assert!(setup.has_joined());

    // Nobody has pressed "Continue" yet.
    let ran = setup.new_computer();
    ran.is(&["resumed", "added", "done"], 0);
    assert_eq!(ran.lines()[2]["accepted"], false);
    assert_eq!(ran.lines()[2]["waits_until_ms"], Value::Null);
}

/// Once it has joined, `--resume` treats this computer like every other one.
#[test]
fn after_the_join_the_background_checks_the_account_key() {
    let setup = Setup::new(vec![plan()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    assert_eq!(setup.run(&RESUME).code, Some(0));
    setup.service.with(|service| service.key_of = None);
    let removed = setup.run(&RESUME);
    assert_eq!(removed.code, Some(1), "{}", removed.stdout);
    assert!(removed.stderr.contains("no request to go on with"));
}

#[test]
fn two_computers_with_one_name_have_their_fingerprints() {
    const ONE: &str = "66be3652a1b2c3d4e5f60718293a4b5c";
    const TWO: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    let setup = Setup::new(vec![plan()])
        .with("by", json!("home-server"))
        .with("by_fingerprint", json!(ONE))
        .with(
            "works_with",
            json!([{"name": "home-server", "fingerprint": ONE},
                {"name": "home-server", "fingerprint": TWO}]),
        );
    is_recorded(&setup.new_computer(), "two-computers-with-one-name");
    // The same from the saved page.
    let again = setup.new_computer();
    assert_eq!(again.lines()[1]["by_fingerprint"], ONE);
    assert_eq!(again.lines()[1]["works_with"][1]["fingerprint"], TWO);
    // The same fact for an app that starts later. Only the time isn't the same in each run.
    let status = setup.run(&["status", "--json"]).stdout;
    let value: Value = serde_json::from_str(&status).unwrap();
    let at = value["added_not_used"]["at_ms"].to_string();
    assert!(at.parse::<u64>().unwrap() > 1_790_000_000_000);
    let recorded = Path::new(FIXTURE).join("status-before-continue.jsonl");
    let recorded = fs::read_to_string(recorded).unwrap();
    assert_eq!(status.replace(&at, "1798740605000"), recorded);
    is_recorded(&setup.run(&ACCEPT), "continue-pressed-two-with-one-name");
    let after = setup.run(&["status", "--json"]).stdout;
    assert!(!after.contains("added_not_used"), "{after}");
    let people = setup.run(&["devices", "accept"]).stdout;
    assert!(
        people.contains("  home-server · 66be3652: connected\n"),
        "{people}"
    );
    assert!(
        people.contains("  home-server · 0f1e2d3c: connected\n"),
        "{people}"
    );

    // What isn't a fingerprint is left out.
    let setup = Setup::new(vec![plan()])
        .with("by_fingerprint", json!("66BE"))
        .with(
            "works_with",
            json!([{"name": "home-server", "fingerprint": 7.to_string()}]),
        );
    let ran = setup.new_computer();
    assert!(!ran.stdout.contains("fingerprint"), "{}", ran.stdout);
}

/// A computer that was in another account is asked about its earlier work at "Continue".
#[test]
fn continue_asks_once_whether_earlier_work_comes_along() {
    let recorded = |name: &str| {
        let folder = "fixtures/login-pair-earlier-work-v1";
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(folder);
        fs::read_to_string(path.join(name)).unwrap()
    };
    let check = json!(["--account", ACCOUNT, "--check"]);
    let question = json!(["--account", ACCOUNT]);
    for (says, file, calls) in [
        (None, None, vec![&check]),
        (Some("nothing"), None, vec![&check]),
        (
            Some("yes"),
            Some("it-comes-along.jsonl"),
            vec![&check, &question],
        ),
        (
            Some("no"),
            Some("it-stays-apart.jsonl"),
            vec![&check, &question],
        ),
    ] {
        let mut setup = Setup::new(vec![plan()]);
        if let Some(says) = says {
            setup.set("earlier_work", json!(says));
        }
        setup
            .new_computer()
            .is(&["add", "taken", "added", "done"], 0);
        let asked = || {
            let log = fs::read_to_string(setup.dir.path().join("cd-work.jsonl"));
            log.unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect::<Vec<Value>>()
        };
        assert!(asked().is_empty(), "asked before \"Continue\"");
        let ran = setup.run(&ACCEPT);
        assert_eq!(ran.code, Some(0), "{says:?}: {}", ran.stderr);
        match file {
            Some(file) => {
                assert_eq!(ran.stdout, recorded(file));
                // Connected Devices' prompt goes to stderr, so an app reads only JSON on stdout.
                assert_eq!(ran.stderr, "Verify it's you\n");
            }
            None => is_recorded(&ran, "continue-pressed"),
        }
        assert_eq!(asked().iter().collect::<Vec<_>>(), calls, "{says:?}");
        assert_eq!(setup.count("new-accept"), 1);

        let people = setup.run(&["devices", "accept"]);
        assert_eq!(people.code, Some(0));
        assert_eq!(
            people.stdout.contains("Its earlier work stays apart."),
            says == Some("no"),
            "{}",
            people.stdout
        );
    }
}

/// Connected Devices can refuse the join only after somebody has pressed "Continue".
#[test]
fn continue_says_when_this_computer_cannot_join() {
    let setup = Setup::new(vec![plan()])
        .with("join_refused", json!("account_key_unproven"))
        .with("earlier_work", json!("yes"));
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    for _ in 0..2 {
        let ran = setup.run(&ACCEPT);
        assert_eq!(ran.events(), ["accepted", "refused"], "{}", ran.stderr);
        assert_ne!(ran.code, Some(0));
        assert_eq!(ran.lines()[0], json!({"event": "accepted"}));
        assert_eq!(ran.refused()["code"], "join_refused");
        let message = ran.refused()["message"].to_string();
        assert!(
            message.contains("couldn't check that the answer"),
            "{message}"
        );
    }
    // There is no use in asking about earlier work then.
    assert!(!setup.dir.path().join("cd-work.jsonl").exists());
}

/// It was added and accepted, and only its connection is missing. A new code isn't possible then,
/// and a restart wouldn't help.
#[test]
fn a_computer_that_still_joins_goes_back_to_its_page() {
    let mut setup = Setup::new(vec![plan()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    setup.run(&ACCEPT).is(&["accepted", "done"], 0);
    setup.set(
        "start_refusal",
        json!({"code": "already_waiting", "detail": null}),
    );
    setup.set("off", json!(["server"]));
    let ran = setup.new_computer();
    ran.is(&["resumed", "added", "done"], 0);
    let done = &ran.lines()[2];
    assert_eq!(done["accepted"], true);
    assert_eq!(done["account"], ACCOUNT);
    assert_eq!(
        done["works_with"],
        json!([{"name": "mac-studio", "connected": true}, {"name": "server", "connected": false}])
    );

    // Without an account key there is no page to go back to.
    let setup = Setup::new(vec![plan()]).with(
        "start_refusal",
        json!({"code": "already_waiting", "detail": null}),
    );
    let refused = setup.new_computer().refused();
    let message = refused["message"].as_str().unwrap();
    assert!(message.contains("was added already"), "{message}");
    assert!(!message.contains("Restart"), "{message}");
}

/// During the wait for another network the computer isn't in the account yet, and is asked all
/// the same, because nobody sits there later.
#[test]
fn earlier_work_is_asked_about_during_the_wait_too() {
    let setup = Setup::new(vec![from_another_network()])
        .with("waits_until_ms", json!(WORKS_AT))
        .with("earlier_work", json!("yes"));
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    let ran = setup.run(&ACCEPT);
    ran.is(&["accepted", "confirm", "done"], 0);
    assert_eq!(ran.lines()[2]["waits_until_ms"], WORKS_AT);
}

/// Another device took the computer out before anybody pressed "Continue" on it.
#[test]
fn a_removed_computer_is_not_asked_to_finish_anything() {
    let setup = Setup::new(vec![plan(), second()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    setup.service.with(|service| service.key_of = None);
    let status = setup.run(&["status"]).stdout;
    assert!(status.contains("was removed from account"), "{status}");
    assert!(!status.contains("ck setup join"), "{status}");
    let status = setup.run(&["status", "--json"]).stdout;
    assert!(!status.contains("added_not_used"), "{status}");

    let ran = setup.run(&ACCEPT);
    ran.is(&["refused"], 3);
    assert_eq!(ran.refused()["code"], "not_in_account");
    assert_eq!(setup.count("new-accept"), 0);
    assert!(!setup.state("new-computer.json").exists());
}

#[test]
fn a_computer_that_was_accepted_while_it_waited_is_finished_too() {
    let mut setup =
        Setup::new(vec![from_another_network()]).with("waits_until_ms", json!(WORKS_AT));
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    setup.run(&ACCEPT).is(&["accepted", "done"], 0);
    assert!(setup.has_run(), "the background still needs it");
    let again = setup.new_computer();
    again.is(&["resumed", "added", "done"], 0);
    assert_eq!(again.lines()[2]["accepted"], true);
    setup.service.with(|service| service.time_has_come());
    assert_eq!(setup.run(&RESUME).code, Some(0));
    assert!(setup.has_joined());
    assert!(setup.keeps_nothing());
    setup.set(
        "start_refusal",
        json!({"code": "already_connected", "detail": {"account_id": ACCOUNT}}),
    );
    let ran = setup.new_computer();
    ran.is(&["refused"], 3);
    assert_eq!(ran.refused()["code"], "already_added");
}

#[test]
fn an_approval_that_is_taken_back_in_the_ten_minutes_leaves_the_computer_outside() {
    for background in [true, false] {
        let setup = Setup::new(vec![from_another_network(), second()]);
        setup
            .new_computer()
            .is(&["add", "taken", "added", "done"], 0);
        setup
            .service
            .with(|service| service.change_what_follows(Then::TakenBack));
        if background {
            let ran = setup.run(&RESUME);
            assert_eq!(ran.code, Some(3));
            assert_eq!(ran.stderr.trim(), format!("ck account: {TAKEN_BACK}"));
        } else {
            let ran = setup.new_computer();
            ran.is(&["refused"], 3);
            assert_eq!(ran.refused()["message"], TAKEN_BACK);
        }
        assert!(!setup.has_joined());
        assert!(setup.keeps_nothing());
        // The way in is open again.
        setup
            .new_computer()
            .is(&["add", "taken", "added", "done"], 0);
    }
}

#[test]
fn continue_says_that_the_approval_was_taken_back() {
    let setup = Setup::new(vec![from_another_network(), second()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    setup
        .service
        .with(|service| service.change_what_follows(Then::TakenBack));
    let ran = setup.run(&ACCEPT);
    ran.is(&["refused"], 3);
    assert_eq!(ran.refused()["code"], "not_in_account");
    assert!(setup.keeps_nothing());
    // It has been said, so the next code comes at once.
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
}

// ---- In the background: `login --finish` ----

#[test]
fn finish_waits_for_the_time_and_then_joins() {
    let setup = Setup::new(vec![from_another_network()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    let file = setup.state("enrollment.json");
    let saved = (
        fs::read(&file).unwrap(),
        fs::metadata(&file).unwrap().modified().unwrap(),
    );
    // The service decides, whatever the clock of this computer says.
    for now in [WORKS_AT - 1, WORKS_AT, WORKS_AT * 2] {
        assert_eq!(
            setup.finish_with(&[("CK_ACCOUNT_TEST_NOW_MS", &now.to_string())]),
            json!({"state": "waiting", "by_itself_at_ms": WORKS_AT})
        );
    }
    assert!(!setup.has_joined());
    assert_eq!(setup.service.count("POST /v1/device/pair/challenge"), 0);
    // The vault asks more often after a change of the file, so waiting must not change it.
    let now = (
        fs::read(&file).unwrap(),
        fs::metadata(&file).unwrap().modified().unwrap(),
    );
    assert!(saved == now);

    setup.service.with(|service| service.time_has_come());
    assert_eq!(
        setup.finish(),
        json!({"state": "finished", "account_id": ACCOUNT})
    );
    assert!(setup.has_joined());
    assert!(!file.exists(), "the vault stops asking");
    assert_eq!(setup.finish(), json!({"state": "none"}));
    assert_eq!(setup.told_the_end(), 0);

    // Nobody has pressed "Continue" yet, so the page comes again with all that it said.
    let ran = setup.new_computer();
    ran.is(&["resumed", "added", "done"], 0);
    assert_eq!(ran.lines()[2]["by"], "iPhone");
    assert_eq!(ran.lines()[2]["waits_until_ms"], Value::Null);
}

#[test]
fn finish_waits_without_a_time_until_the_device_has_decided() {
    let undecided = Plan {
        then: Then::NeverApproves,
        ..plan()
    };
    let setup = Setup::new(vec![undecided]);
    setup.is_interrupted();
    assert_eq!(setup.finish(), json!({"state": "waiting"}));
    assert!(setup.has_run());
    let sent = setup.service.bodies("POST /v1/adds/:id/messages");
    assert_eq!(sent[1], sent[2], "the last message again, the same bytes");
    setup
        .service
        .with(|service| service.change_what_follows(Then::Approves(0)));
    assert_eq!(setup.finish()["state"], "finished");
    assert!(setup.has_joined());
}

#[test]
fn finish_puts_an_older_sign_in_back_if_the_new_run_ends_without_an_approval() {
    for gone in [false, true] {
        let undecided = Plan {
            then: Then::NeverApproves,
            ..plan()
        };
        let setup = Setup::new(vec![undecided, second()]);
        setup.has_signed_in("pending");
        let file = setup.state("enrollment.json");
        let (sign_in, machine) = (
            fs::read(&file).unwrap(),
            fs::read(setup.state("machine.json")).unwrap(),
        );
        setup.is_interrupted();
        assert_ne!(fs::read(&file).unwrap(), sign_in);
        setup.service.with(|service| {
            if gone {
                service.expire();
            } else {
                service.change_what_follows(Then::Declines);
            }
        });
        assert_eq!(setup.finish(), json!({"state": "cancelled"}));
        assert_eq!(fs::read(&file).unwrap(), sign_in);
        assert_eq!(fs::read(setup.state("machine.json")).unwrap(), machine);
        assert_eq!(setup.told_the_end(), 1);
        // The next one is about the older sign-in again.
        assert_eq!(setup.finish()["state"], "waiting");
        // Connected Devices takes a new code only now.
        setup
            .new_computer()
            .is(&["add", "taken", "added", "done"], 0);
    }
}

#[test]
fn an_approval_ends_an_older_sign_in() {
    let setup = Setup::new(vec![from_another_network()]);
    setup.has_signed_in("pending");
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    let saved: Value =
        serde_json::from_slice(&fs::read(setup.state("enrollment.json")).unwrap()).unwrap();
    assert!(saved.get("sign_in").is_none());
    setup.service.with(|service| service.time_has_come());
    assert_eq!(setup.finish()["state"], "finished");
    assert!(!setup.state("enrollment.json").exists());
}

#[test]
fn finish_reports_an_approval_that_was_taken_back() {
    let setup = Setup::new(vec![from_another_network(), second()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    setup
        .service
        .with(|service| service.change_what_follows(Then::TakenBack));
    assert_eq!(setup.finish(), json!({"state": "cancelled"}));
    assert!(setup.keeps_nothing() && !setup.has_joined());
    assert_eq!(setup.told_the_end(), 1);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
}

#[test]
fn finish_and_a_running_code_keep_out_of_each_others_way() {
    let setup = nobody_scans();
    let running = setup.start();
    running.expect("add");
    assert_eq!(setup.finish(), json!({"state": "busy"}));
    running.kill();

    let setup = Setup::new(vec![from_another_network()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    let asked = setup.service.count("GET /v1/adds/:id");
    setup.service.with(|service| {
        service.hangs = Some(Box::new(|route, _| route == "GET /v1/adds/:id"));
    });
    let mut finish = setup
        .command(&["login", "--finish"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    wait_until("the question of --finish", || {
        setup.service.count("GET /v1/adds/:id") > asked
    });
    let ran = setup.new_computer();
    finish.kill().unwrap();
    finish.wait().unwrap();
    ran.is(&["refused"], 1);
    assert_eq!(ran.refused()["code"], "enrollment_busy");
    assert!(setup.has_run());
}

#[test]
fn finish_that_breaks_off_is_unfinished_and_the_next_one_goes_on() {
    for route in [
        "POST /v1/device/pair/challenge",
        "POST /v1/machine/enrollments/:id/collect",
    ] {
        let setup = Setup::new(vec![from_another_network()]);
        setup
            .new_computer()
            .is(&["add", "taken", "added", "done"], 0);
        setup.service.with(|service| {
            service.time_has_come();
            service.lost = vec![route];
        });
        assert_eq!(setup.finish(), json!({"state": "unfinished"}), "{route}");
        assert!(setup.has_run(), "{route}");
        assert_eq!(setup.finish()["state"], "finished", "{route}");
        assert!(setup.has_joined());
        assert!(!setup.state("enrollment.json").exists());
    }
    // The same if its time is over.
    let setup = Setup::new(vec![from_another_network()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    setup.service.with(|service| {
        service.time_has_come();
        service.hangs = Some(Box::new(|route, _| {
            route == "POST /v1/device/pair/challenge"
        }));
    });
    assert_eq!(
        setup.finish_with(&[("CK_ACCOUNT_TEST_FINISH_TIMEOUT_MS", "3000")]),
        json!({"state": "unfinished"})
    );
    setup.service.with(|service| service.hangs = None);
    assert_eq!(setup.finish()["state"], "finished");
}

/// Connected Devices would forget an approval that still counts.
#[test]
fn without_an_answer_connected_devices_is_never_told_that_it_is_over() {
    const READ: &str = "GET /v1/adds/:id";
    let setup = Setup::new(vec![from_another_network()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    setup.service.with(|service| service.lost = vec![READ]);
    assert_eq!(setup.finish(), json!({"state": "unreachable"}));
    setup.service.with(|service| {
        service
            .refusals
            .insert(READ, vec![(503, json!({})), (502, json!({}))]);
    });
    assert_eq!(setup.finish(), json!({"state": "unreachable"}));
    assert_eq!(setup.run(&RESUME).code, Some(1));
    // The same for an app that asks again and again.
    setup.service.with(|service| service.lost = vec![READ; 5]);
    setup.new_computer().is(&["resumed", "refused"], 1);
    assert_eq!(setup.told_the_end(), 0);
    assert_eq!(setup.count("new-stop"), 0);
    assert!(setup.has_run());
    setup.service.with(|service| service.time_has_come());
    assert_eq!(setup.finish()["state"], "finished");
}

/// A device's "yes" can be stored although this program never got the answer of that step.
#[test]
fn a_used_up_code_leaves_a_stored_approval_alone() {
    let wrong = Plan {
        scan: Scan::Wrong,
        ..plan()
    };
    let setup = Setup::new(vec![wrong, second()]);
    setup
        .new_computer()
        .is(&["add", "add", "taken", "added", "done"], 0);
    assert_eq!(setup.count("new-stop"), 1);
    assert_eq!(setup.told_the_end(), 0);

    let setup = Setup::new(vec![plan(), second()]).with("lost_approval", json!(true));
    setup
        .new_computer()
        .is(&["add", "taken", "add", "taken", "added", "done"], 0);
    assert!(setup.service.with(|service| service.is_withdrawn(0)));
    assert_eq!(setup.told_the_end(), 1, "the service said that it's over");
}

#[test]
fn the_status_names_the_time_of_a_waiting_computer() {
    let setup = Setup::new(vec![from_another_network()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    let joining = || {
        let ran = setup.run(&["status", "--json"]);
        let status: Value = serde_json::from_str(&ran.stdout).unwrap();
        assert_eq!(status["signed_in"], false);
        status["joining"].clone()
    };
    let waiting = json!({"state": "waiting", "account_id": ACCOUNT, "by_itself_at_ms": WORKS_AT});
    assert_eq!(joining(), waiting);
    let text = setup.run(&["status"]).stdout;
    assert!(
        text.contains("works with your other computers from"),
        "{text}"
    );
    assert!(!text.contains("4711") && !text.contains("code"), "{text}");
    // Without an answer of the service, what was known before still counts.
    setup
        .service
        .with(|service| service.lost = vec!["GET /v1/adds/:id"]);
    assert_eq!(joining(), waiting);
    setup.service.with(|service| service.time_has_come());
    assert_eq!(
        joining(),
        json!({"state": "approved", "account_id": ACCOUNT})
    );
    setup
        .service
        .with(|service| service.change_what_follows(Then::TakenBack));
    assert_eq!(
        joining(),
        json!({"state": "cancelled", "account_id": ACCOUNT})
    );
    // Only looking changes nothing.
    assert!(setup.has_run());
    assert_eq!(setup.told_the_end(), 0);
}

// ---- Lost answers ----

#[test]
fn a_lost_answer_is_asked_for_again_with_the_same_bytes() {
    for route in [
        "POST /v1/adds",
        "POST /v1/adds/:id/messages",
        "GET /v1/adds/:id",
        "POST /v1/device/pair",
    ] {
        let setup = Setup::new(vec![plan()]);
        setup.service.with(|service| service.lost = vec![route]);
        setup
            .new_computer()
            .is(&["add", "taken", "added", "done"], 0);
        let sent = setup.service.bodies(route);
        assert_eq!(sent[0], sent[1], "{route}");
        assert_eq!(setup.service.with(|service| service.adds.len()), 1);
        assert!(setup.has_joined());
    }
    let wrong = Plan {
        scan: Scan::Wrong,
        ..plan()
    };
    let setup = Setup::new(vec![wrong, second()]);
    setup
        .service
        .with(|service| service.lost = vec!["DELETE /v1/adds/:id"]);
    setup
        .new_computer()
        .is(&["add", "add", "taken", "added", "done"], 0);
    assert_eq!(setup.service.count("DELETE /v1/adds/:id"), 2);
}

/// A challenge isn't repeated: the service gives new credentials for a new one.
#[test]
fn a_lost_challenge_starts_the_join_again() {
    let setup = Setup::new(vec![plan()]);
    setup
        .service
        .with(|service| service.lost = vec!["POST /v1/device/pair/challenge"]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    assert!(setup.has_joined());
}

// ---- Old parts and refusals ----

#[test]
fn an_older_service_is_noticed_before_a_code_is_shown() {
    let setup = Setup::new(vec![]);
    let refuse = |code: &str, status| {
        setup.service.with(|service| {
            let list = service.refusals.entry("POST /v1/adds").or_default();
            list.push((status, json!({"error": code})));
        });
        setup.new_computer()
    };
    let ran = refuse("not_found", 404);
    ran.is(&["refused"], 3);
    assert_eq!(ran.refused()["code"], "new_computer_unsupported");
    // This one is about a single request, so it says nothing about the service.
    assert_eq!(
        refuse("add_not_found", 404).refused()["code"],
        "service_refused"
    );
}

#[test]
fn a_connected_devices_without_the_new_status_never_asks_to_confirm() {
    let setup = Setup::new(vec![plan()])
        .with("old_status", json!(true))
        .with("confirm", json!("yes"));
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
}

#[test]
fn the_services_refusals_are_plain_sentences() {
    for (status, code, wait, expected, name) in [
        (
            429,
            "rate_limited",
            Some(600),
            "New codes were asked for too often from this network. Try again in 10 minutes.",
            "service_refused",
        ),
        (
            503,
            "add_busy",
            Some(60),
            "Too many computers are being added everywhere right now. Try again in 1 minute.",
            "service_refused",
        ),
        (
            409,
            "add_conflict",
            None,
            "The code can't be used any more. Try again to get a new one.",
            "service_refused",
        ),
        (
            400,
            "bad_request",
            None,
            "CortexKit didn't understand this computer. Update CortexKit on this computer, then try again.",
            "service_refused",
        ),
    ] {
        let setup = Setup::new(vec![]);
        let mut body = json!({"error": code});
        if let Some(wait) = wait {
            body["retry_after_s"] = json!(wait);
        }
        setup.service.with(|service| {
            service.refusals.insert("POST /v1/adds", vec![(status, body)]);
        });
        let ran = setup.new_computer();
        ran.is(&["refused"], 1);
        assert_eq!(ran.refused()["message"], expected);
        assert_eq!(ran.refused()["code"], name);
        assert_eq!(ran.refused()["retry_after_s"].as_u64(), wait);
    }
    for (code, expected, name, kept) in [
        ("enrolled_elsewhere", "This computer is in another account now. Take it out of that account first.", "in_other_account", false),
        ("enroll_conflict", "This computer is still in the list of your account. Remove it there on another computer, then try again.", "service_refused", false),
        ("key_limit", "Your account has no place left for another computer. Remove one that you don't use any more, then try again.", "account_full", true),
        ("key_retired", "This computer was in an account before and needs a new key for it. Try again to get a new code.", "service_refused", false),
    ] {
        let setup = Setup::new(vec![plan()]);
        setup.service.with(|service| {
            service
                .refusals
                .insert("POST /v1/device/pair/challenge", vec![(409, json!({"error": code}))]);
        });
        let ran = setup.new_computer();
        ran.is(&["add", "taken", "added", "refused"], 1);
        assert_eq!(ran.refused()["message"], expected);
        assert_eq!(ran.refused()["code"], name, "{code}");
        assert_eq!(setup.has_run(), kept, "{code}");
    }
}

#[test]
fn without_a_connection_the_person_reads_so() {
    let mut setup = Setup::new(vec![]);
    let mut material = setup.codes["material"].clone();
    // Nothing listens on port 9 of this computer.
    material["rendezvous_url"] = json!("http://127.0.0.1:9");
    setup.set("material", material);
    let ran = setup.new_computer();
    ran.is(&["refused"], 1);
    assert_eq!(ran.refused()["code"], "transport_error");
    assert_eq!(ran.refused()["message"], "This computer can't reach CortexKit right now. Check its internet connection. Then try again.");
}

// ---- Secrets ----

#[test]
fn secrets_are_only_in_the_line_with_the_code() {
    let wrong = Plan {
        scan: Scan::Wrong,
        ..plan()
    };
    let setup = Setup::new(vec![wrong, from_another_network()]);
    let first = setup.new_computer();
    first.is(&["add", "add", "taken", "added", "done"], 0);
    let resumed = setup.run(&RESUME);
    let bearers: Vec<String> = setup.service.with(|service| {
        let bearers = service
            .seen
            .iter()
            .filter_map(|(_, request)| request.bearer());
        bearers.map(str::to_owned).collect()
    });
    assert!(!bearers.is_empty());
    let calls = setup.steps();
    let mut secrets = bearers.clone();
    for call in &calls {
        for member in ["m1", "m3"] {
            if let Some(message) = call["input"][member].as_str() {
                secrets.push(message.into());
            }
        }
    }
    for body in setup.service.bodies("POST /v1/adds/:id/messages") {
        let body: Value = serde_json::from_str(&body).unwrap();
        secrets.push(body["body"].as_str().unwrap().into());
    }
    let printed = [
        &first.stdout,
        &first.stderr,
        &resumed.stdout,
        &resumed.stderr,
    ];
    for text in printed {
        for secret in &secrets {
            assert!(!text.contains(secret), "a secret was printed");
        }
        for (at, line) in text.lines().enumerate() {
            let is_code = line.contains("\"event\":\"add\"");
            for shown in ["471183025519", "902214476038", "SAMPLE"] {
                assert!(is_code || !line.contains(shown), "line {at} has the code");
            }
        }
    }
    for call in &calls {
        let args = call["args"].to_string();
        for secret in &secrets {
            assert!(!args.contains(secret), "a secret was an argument");
        }
        assert!(!args.contains("4711"), "the digits were an argument");
        assert!(
            !bearers
                .iter()
                .any(|bearer| call["input"].to_string().contains(bearer)),
            "the bearer is for the service alone"
        );
    }
}

// ---- What a computer is before ----

#[test]
fn a_waiting_sign_in_stays_until_the_new_approval_takes_its_place() {
    let setup = Setup::new(vec![plan()]);
    setup.has_signed_in("pending");
    let before = fs::read(setup.state("enrollment.json")).unwrap();
    setup.service.with(|service| {
        service.hangs = Some(Box::new(|route, request| {
            route == "GET /v1/adds/:id" && request.query.as_deref().unwrap().starts_with("after=4")
        }));
    });
    let running = setup.start();
    running.expect_all(&["add", "taken"]);
    wait_until("the question after the last message", || {
        setup.service.count("GET /v1/adds/:id") >= 3
    });
    let both: Value =
        serde_json::from_slice(&fs::read(setup.state("enrollment.json")).unwrap()).unwrap();
    let before: Value = serde_json::from_slice(&before).unwrap();
    assert_eq!(both["sign_in"], before, "it stays beside the new run");
    running.kill();
    setup.service.with(|service| service.hangs = None);
    setup.new_computer().is(&["resumed", "added", "done"], 0);
    assert!(setup.has_joined());
    assert!(!setup.state("enrollment.json").exists());
    assert_eq!(setup.count("cancel"), 0, "it isn't withdrawn");
}

#[test]
fn a_sign_in_that_was_approved_meanwhile_is_finished_instead() {
    let setup = Setup::new(vec![]);
    setup.has_signed_in("active");
    let ran = setup.new_computer();
    ran.is(&["resumed", "added", "done"], 0);
    assert_eq!(ran.lines()[2]["account"], ACCOUNT);
    assert_eq!(ran.lines()[2]["account_name"], "olga@example.com");
    assert!(setup.has_joined());
    assert_eq!(setup.service.count("POST /v1/adds"), 0);

    // Here the service says it only when the computer wants to join.
    let setup = Setup::new(vec![plan()]);
    setup.has_signed_in("pending");
    setup.service.with(|service| {
        service.refusals.insert(
            "POST /v1/device/pair/challenge",
            vec![(409, json!({"error": "enroll_conflict"}))],
        );
        service.hangs = Some(Box::new(|route, _| {
            route == "POST /v1/device/pair/challenge"
        }));
    });
    let running = setup.start();
    running.expect_all(&["add", "taken", "added"]);
    setup.service.with(|service| {
        service.hangs = None;
        service.earlier.as_mut().unwrap()["state"] = json!("active");
    });
    running.kill();
    setup
        .new_computer()
        .is(&["resumed", "added", "resumed", "added", "done"], 0);
    assert!(setup.has_joined());
}

#[test]
fn a_sign_in_that_has_ended_gets_a_new_key_and_a_code() {
    let mut setup = Setup::new(vec![plan()]);
    setup.has_signed_in("cancelled");
    setup.set("machine_key_id", json!("signing:ck-account-machine:2"));
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    assert!(setup.has_joined());
}

#[test]
fn the_name_is_checked_before_anything_is_sent() {
    let long = "é".repeat(33);
    for name in ["", "a|b", "two\nlines", long.as_str()] {
        let setup = Setup::new(vec![]);
        let ran = setup.run(&["login", "--pair", "--json", "--new", "--name", name]);
        ran.is(&["refused"], 1);
        assert_eq!(ran.refused()["code"], "invalid_machine_name", "{name:?}");
        assert!(setup.steps().is_empty() && setup.service.routes().is_empty());
        // The same goes for the name that the system gives this computer.
        let mut command = setup.command(&NEW);
        command.env("CK_ACCOUNT_TEST_SYSTEM_NAME", "x".repeat(65));
        let output = command.output().unwrap();
        let line: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(line["code"].as_str().unwrap().ends_with("_machine_name"));
        assert!(setup.steps().is_empty());
    }
    let composed = "B\u{fc}ro";
    let setup = Setup::new(vec![plan()]).with("name", json!(composed));
    setup.service.with(|service| service.name = composed.into());
    let ran = setup.run(&[
        "login",
        "--pair",
        "--json",
        "--new",
        "--name",
        "Bu\u{308}ro",
    ]);
    ran.is(&["add", "taken", "added", "done"], 0);
    assert_eq!(
        Machine::load(&setup.state("machine.json")).unwrap().label,
        composed
    );
}

#[test]
fn new_goes_only_with_pair_and_json() {
    let setup = Setup::new(vec![]);
    for args in [
        &["login", "--new"][..],
        &["login", "--pair", "--new"],
        &["login", "--pair", "--json", "--new", "--account", ACCOUNT],
        &["login", "--pair", "--json", "--new", "--signed-in"],
        &["login", "--pair", "--json", "--new", "--resume"],
        &["login", "--pair", "--json", "--new", "--paste"],
        &["--paste", "login", "--pair", "--json", "--new"],
        &["login", "--pair", "--json", "--new", "--no-pair"],
        &["login", "--pair", "--json", "--new", "--method", "github"],
        &["login", "--pair", "--json", "--name", "Test"],
    ] {
        let ran = setup.run(args);
        assert_eq!(ran.code, Some(2), "{args:?} {}", ran.stdout);
        assert!(ran.stdout.is_empty());
    }
    assert!(setup.steps().is_empty() && setup.service.routes().is_empty());
}

#[test]
fn two_runs_at_once_are_refused_in_plain_words() {
    let setup = nobody_scans();
    let running = setup.start();
    running.expect("add");
    let ran = setup.new_computer();
    ran.is(&["refused"], 1);
    assert_eq!(ran.refused()["code"], "enrollment_busy");
}

// ---- "Continue" and the status ----

#[test]
fn a_computer_that_was_added_in_another_way_needs_no_continue() {
    let setup = Setup::new(vec![]);
    setup.is_in(ACCOUNT);
    let ran = setup.run(&ACCEPT);
    ran.is(&["done"], 0);
    assert_eq!(ran.lines()[0]["account"], ACCOUNT);
    assert_eq!(ran.lines()[0]["accepted"], true);

    let setup = Setup::new(vec![]);
    let ran = setup.run(&ACCEPT);
    ran.is(&["refused"], 3);
    assert_eq!(ran.refused()["code"], "not_in_account");
}

/// Somebody can press "Continue" while this computer is still joining. Without the wait it said
/// "done" with no other computer, and nothing was accepted.
#[test]
fn continue_waits_until_the_computer_is_in_the_account() {
    for keeps_page in [true, false] {
        let added = || {
            let setup = Setup::new(vec![plan()]);
            setup
                .new_computer()
                .is(&["add", "taken", "added", "done"], 0);
            if !keeps_page {
                fs::remove_file(setup.state("new-computer.json")).unwrap();
            }
            setup
        };
        let mut setup = added();
        setup.set("join_takes", json!(3));
        let ran = setup.run(&ACCEPT);
        is_recorded(&ran, "continue-pressed");
        assert_eq!(setup.count("new-accept"), 1);

        let mut setup = added();
        setup.set("join_takes", json!(1000));
        let ran = setup.run(&ACCEPT);
        ran.is(&["refused"], 4);
        assert_eq!(ran.refused()["code"], "not_ready");
        assert_eq!(setup.count("new-accept"), 0);
    }

    let mut setup = Setup::new(vec![plan()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    setup.set("yes_gets_lost", json!(true));
    setup.run(&ACCEPT).is(&["refused"], 4);
    setup.set("yes_gets_lost", json!(false));
    is_recorded(&setup.run(&ACCEPT), "continue-pressed");
}

/// Connected Devices knows about it also if this program's own file is gone.
#[test]
fn an_unaccepted_computer_is_recognized_without_the_saved_run() {
    let setup = Setup::new(vec![plan()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    fs::remove_file(setup.state("new-computer.json")).unwrap();
    let ran = setup.new_computer();
    ran.is(&["resumed", "added", "done"], 0);
    assert_eq!(ran.lines()[2]["accepted"], false);
    setup.run(&ACCEPT).is(&["accepted", "done"], 0);
}

#[test]
fn the_status_says_that_nobody_pressed_continue_yet() {
    const SENTENCE: &str = "This computer isn't used yet: run `ck setup join` to finish adding it.";
    let setup = Setup::new(vec![from_another_network()]);
    setup
        .new_computer()
        .is(&["add", "taken", "added", "done"], 0);
    assert!(setup.run(&["status"]).stdout.contains(SENTENCE));
    let json =
        || -> Value { serde_json::from_str(&setup.run(&["status", "--json"]).stdout).unwrap() };
    let waiting = json();
    let at = waiting["added_not_used"]["at_ms"].as_u64().unwrap();
    assert!(at > 1_790_000_000_000, "{at}");
    assert_eq!(
        waiting["added_not_used"],
        json!({"by": "iPhone", "at_ms": at})
    );
    setup.run(&ACCEPT).is(&["accepted", "done"], 0);
    assert!(!setup.run(&["status"]).stdout.contains(SENTENCE));
    assert!(json().get("added_not_used").is_none());
}
