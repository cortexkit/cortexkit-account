//! The account service's recorded runs of a new computer (`fixtures/add-computer-v1`): the program
//! has to send the recorded requests, and to go on with the recorded replies.

use super::*;
use crate::support::standin::{StandIn, Step};
use cortexkit_account_cli::device_transcript::PairMetadata;
use ed25519_dalek::Signer;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/add-computer-v1"
);

fn read(name: &str) -> Value {
    serde_json::from_slice(&fs::read(Path::new(DIR).join(name)).unwrap()).unwrap()
}

struct Recorded {
    steps: Vec<Value>,
    seed: [u8; 32],
}

impl Recorded {
    fn new(run: &str, seed: u8) -> Self {
        Self {
            steps: read("whole-way.json")["runs"][run]
                .as_array()
                .unwrap()
                .clone(),
            seed: [seed; 32],
        }
    }

    fn step(&self, name: &str) -> &Value {
        let found = self.steps.iter().find(|step| step["name"] == name);
        found.unwrap_or_else(|| panic!("recorded step {name}"))
    }

    fn sent(&self, name: &str) -> &Value {
        &self.step(name)["request"]["body"]
    }

    fn got(&self, name: &str) -> &Value {
        &self.step(name)["reply"]["body"]
    }

    fn id(&self) -> &str {
        self.sent("the new computer asks")["request_id"]
            .as_str()
            .unwrap()
    }

    fn bearer(&self) -> &str {
        self.step("the new computer reads message 1")["request"]["authorization"]
            .as_str()
            .unwrap()
    }

    /// The recorded request, answered with the recorded reply. `query` replaces how long the
    /// recorded reader waited, which is every reader's own choice.
    fn serve(&self, name: &str, query: Option<&str>) -> Step {
        let step = self.step(name);
        let method = match step["request"]["method"].as_str().unwrap() {
            "GET" => "GET",
            "POST" => "POST",
            other => panic!("{other}"),
        };
        let mut path = step["request"]["path"].as_str().unwrap().to_owned();
        if let Some(query) = query {
            let without = path.split('?').next().unwrap();
            path = format!("{without}?{query}");
        }
        let body = step["request"]["body"].clone();
        let bearer = step["request"]["authorization"].clone();
        let name = name.to_owned();
        Step::new(method, path, step["reply"]["body"].clone())
            .status(step["reply"]["status"].as_u64().unwrap() as u16)
            .expect(move |request| {
                assert_eq!(request.body.clone().unwrap_or(Value::Null), body, "{name}");
                assert_eq!(request.bearer().map_or(Value::Null, |b| json!(b)), bearer);
            })
    }

    /// No reader of message 3 was recorded, only the device that sent it.
    fn serve_message_3(&self) -> Step {
        let mut reply = self.got("the new computer reads message 1").clone();
        reply["messages"] = json!([self.sent("message 3")]);
        let bearer = self.bearer().to_owned();
        let path = format!("/v1/adds/{}?after=1&wait_s=20", self.id());
        Step::new("GET", path, reply)
            .expect(move |request| assert_eq!(request.bearer(), Some(bearer.as_str())))
    }

    fn exchange(&self) -> Vec<Step> {
        vec![
            self.serve("the new computer asks", None),
            self.serve("the new computer reads message 1", None),
            self.serve("message 2", None),
            self.serve_message_3(),
            self.serve("message 4", None),
        ]
    }

    /// The join, with what only the operating system changes.
    fn join(&self) -> Vec<Step> {
        const CHALLENGE: &str = "the new computer joins: challenge";
        const PAIR: &str = "the new computer joins: its three proofs";
        let platform = machine::build_platform();
        let mut asked = self.sent(CHALLENGE).clone();
        let mut challenge = self.got(CHALLENGE).clone();
        let mut registered = self.got(PAIR).clone();
        let hash = PairMetadata {
            capabilities: Some(vec!["device-approval-v1".into()]),
            name: registered["enrollment"]["device_name"]
                .as_str()
                .unwrap()
                .into(),
            platform: platform.into(),
            push_seal_pubkey_hex: None,
        }
        .sha256_hex();
        let recorded_hash = challenge["metadata_sha256"].as_str().unwrap().to_owned();
        assert!(platform != "macos" || hash == recorded_hash);
        let line = challenge["transcript_body"]
            .as_str()
            .unwrap()
            .replace(&recorded_hash, &hash);
        asked["platform"] = json!(platform);
        challenge["metadata_sha256"] = json!(hash);
        challenge["transcript_body"] = json!(line);
        registered["enrollment"]["platform"] = json!(platform);
        let mut proofs = self.sent(PAIR).clone();
        let key = SigningKey::from_bytes(&self.seed);
        let signature = hex(&key
            .sign(format!("ck-pair-machine-v1|{line}").as_bytes())
            .to_bytes());
        assert!(platform != "macos" || proofs["machine_sig_hex"] == signature);
        proofs["machine_sig_hex"] = json!(signature);
        let exactly = |method, path: &str, body: Value, reply: Value| {
            Step::new(method, path, reply).expect(move |request| assert_eq!(request.body(), &body))
        };
        let status = json!({"enrollment": registered["enrollment"], "retry_after_s": 5});
        let bearer = registered["machine_enrollment_token"].clone();
        vec![
            exactly("POST", "/v1/device/pair/challenge", asked, challenge),
            exactly("POST", "/v1/device/pair", proofs, registered),
            Step::new(
                "GET",
                format!("/v1/machine/enrollments/{}", self.id()),
                status,
            )
            .expect(move |request| assert_eq!(request.bearer(), bearer.as_str())),
            self.serve("account key: collect challenge", None),
            self.serve("account key: collect", None),
        ]
    }

    /// A computer with the recorded keys, whose Connected Devices has the recorded messages.
    fn setup(&self, base: &str) -> Setup {
        let mut setup = Setup::new(vec![]);
        setup.service.base = base.into();
        let ask = self
            .steps
            .iter()
            .find(|step| step["request"]["path"] == "/v1/device/pair/challenge");
        let sent = ask.map_or(Value::Null, |step| step["request"]["body"].clone());
        let proofs = self
            .steps
            .iter()
            .find(|step| step["request"]["path"] == "/v1/device/pair")
            .map(|step| step["request"]["body"].clone());
        let of = |name: &str, default: &str| sent[name].as_str().unwrap_or(default).to_owned();
        let find = self.got("the new computer asks")["find"].as_str().unwrap();
        setup.codes["machine_public_key"] = json!(hex(SigningKey::from_bytes(&self.seed)
            .verifying_key()
            .as_bytes()));
        setup.codes["screen"] = json!({find: {"digits": format!("{find}00000000"),
            "qr": qr(find, "SAMPLE")}});
        setup.codes["material"]["x25519_pubkey_hex"] = json!(of("x25519_pubkey_hex", X25519));
        setup.codes["material"]["ed25519_pubkey_hex"] = json!(of("ed25519_pubkey_hex", ED25519));
        setup.codes["material"]["rendezvous_url"] = json!(base);
        setup.codes["recorded"] = json!({
            "m0": self.sent("the new computer asks")["m0"],
            "m1": self.got("the new computer reads message 1")["messages"][0]["body"],
            "m2": self.sent("message 2")["body"],
            "m3": self.sent("message 3")["body"],
            "m4": self.sent("message 4")["body"],
        });
        if let Some(proofs) = proofs {
            setup.codes["recorded"]["proofs"] = json!({
                "device_ed25519_sig_hex": proofs["device_ed25519_sig_hex"],
                "device_x25519_proof_hex": proofs["device_x25519_proof_hex"]});
        }
        let config = json!({"mode": "pair-login", "seed": hex(&self.seed), "codes": setup.codes});
        platform::native_vault(setup.dir.path(), config);
        setup
    }

    fn run(&self, setup: &Setup, name: &str, args: &[&str]) -> Ran {
        let output = finished(
            setup
                .command(args)
                .env("CK_ACCOUNT_TEST_SYSTEM_NAME", name)
                .env(
                    "CK_ACCOUNT_TEST_ADD_KEYS",
                    format!("{} {}", self.id(), self.bearer()),
                )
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
}

fn with_account(setup: &mut Setup, seed: [u8; 32], name: &str, account: &Value) {
    setup.codes["account"] = account.clone();
    setup.codes["name"] = json!(name);
    let config = json!({"mode": "pair-login", "seed": hex(&seed), "codes": setup.codes});
    platform::native_vault(setup.dir.path(), config);
}

#[test]
fn the_recorded_runs_in_the_same_network_are_repeated() {
    joins_at_once("same network, approved on a computer", 0x56);
    joins_at_once(
        "approved on a phone with one signature over both texts",
        0x66,
    );
}

fn joins_at_once(run: &str, seed: u8) {
    let recorded = Recorded::new(run, seed);
    let approved = "the new computer reads that it is approved";
    let mut steps = recorded.exchange();
    steps.push(recorded.serve(approved, Some("after=4&wait_s=8")));
    steps.extend(recorded.join());
    let server = StandIn::new(steps);
    let mut setup = recorded.setup(&server.base);
    let add = &recorded.got(approved)["add"];
    with_account(&mut setup, recorded.seed, "Juniper studio", &add["account"]);
    let ran = recorded.run(&setup, "Juniper studio", &NEW);
    ran.is(&["add", "taken", "added", "done"], 0);
    server.finish();
    let expires: u64 = recorded.got("the new computer asks")["expires_at_ms"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(ran.lines()[0]["expires_at_ms"], expires);
    assert_eq!(ran.lines()[3]["account"], add["account"]);
    assert_eq!(ran.lines()[3]["account_name"], add["account_name"]);
}

#[test]
fn the_recorded_run_from_another_network_is_repeated() {
    let recorded = Recorded::new("another network, approved on a phone", 0x5a);
    let waits = "the new computer reads how long it waits";
    let mut steps = recorded.exchange();
    steps.push(recorded.serve(waits, Some("after=4&wait_s=8")));
    steps.push(recorded.serve("the new computer reads that it is approved", None));
    steps.extend(recorded.join());
    let server = StandIn::new(steps);
    let mut setup = recorded.setup(&server.base);
    let add = &recorded.got(waits)["add"];
    with_account(&mut setup, recorded.seed, "Rented server", &add["account"]);
    let ran = recorded.run(&setup, "Rented server", &NEW);
    ran.is(&["add", "taken", "added", "done"], 0);
    assert_eq!(ran.lines()[3]["waits_until_ms"], 1_925_039_400_000_u64);
    let ran = recorded.run(&setup, "Rented server", &RESUME);
    assert_eq!(ran.code, Some(0), "{}{}", ran.stdout, ran.stderr);
    server.finish();
}

#[test]
fn the_recorded_withdrawals_leave_the_computer_outside() {
    is_taken_back("taken back with a phone during the ten minutes");
    is_taken_back("taken back with a computer during the ten minutes");
}

fn is_taken_back(run: &str) {
    // This computer never joins, so its key isn't in the recording and can be any.
    let recorded = Recorded::new(run, 0x5e);
    // The recorded computer didn't ask between the approval and the withdrawal. The other run has
    // that answer.
    let other = Recorded::new("another network, approved on a phone", 0x5a);
    let mut waits = other
        .got("the new computer reads how long it waits")
        .clone();
    waits["request_id"] = json!(recorded.id());
    let account = waits["add"]["account"].clone();
    let mut steps = recorded.exchange();
    steps.push(Step::new(
        "GET",
        format!("/v1/adds/{}?after=4&wait_s=8", recorded.id()),
        waits,
    ));
    steps.push(recorded.serve("the new computer hears that it is over", Some("after=4")));
    let server = StandIn::new(steps);
    let mut setup = recorded.setup(&server.base);
    with_account(&mut setup, recorded.seed, "Borrowed laptop", &account);
    recorded
        .run(&setup, "Borrowed laptop", &NEW)
        .is(&["add", "taken", "added", "done"], 0);
    let ran = recorded.run(&setup, "Borrowed laptop", &RESUME);
    assert_eq!(ran.code, Some(3));
    assert_eq!(ran.stderr.trim(), format!("ck account: {TAKEN_BACK}"));
    server.finish();
    assert!(!setup.state("new-computer.json").exists());
    assert!(!setup.state("machine.json").exists());
}

/// The recorded answer with this name: its status, its body, and the request that it was for.
fn answer(name: &str) -> (u16, Value, String) {
    let all = read("rendezvous.json");
    let found = all
        .as_array()
        .unwrap()
        .iter()
        .find(|one| one["name"] == name);
    let found = found.unwrap_or_else(|| panic!("recorded answer {name}"));
    let path = found["request"]["path"].as_str().unwrap();
    let id = path.split(['/', '?']).nth(3).unwrap_or_default().to_owned();
    (
        found["reply"]["status"].as_u64().unwrap() as u16,
        serde_json::from_str(found["reply"]["body"].as_str().unwrap()).unwrap_or(Value::Null),
        id,
    )
}

#[test]
fn the_recorded_refusals_end_the_run_with_a_sentence() {
    for (name, route, code, exit, wait) in [
        (
            "IPv6 start limit",
            "POST /v1/adds",
            "service_refused",
            1,
            Some(3600),
        ),
        (
            "Desk is at its open request cap",
            "POST /v1/adds",
            "service_refused",
            1,
            Some(600),
        ),
        (
            "Request id collision",
            "POST /v1/adds",
            "service_refused",
            1,
            None,
        ),
        (
            "Feature off",
            "POST /v1/adds",
            "new_computer_unsupported",
            3,
            None,
        ),
        (
            "First pair attempt refused",
            "POST /v1/device/pair",
            "account_deletion_pending",
            6,
            None,
        ),
        (
            "Registration commits but its reply is lost",
            "POST /v1/device/pair",
            "pair_reply_unconfirmed",
            1,
            Some(60),
        ),
    ] {
        let setup = Setup::new(vec![plan()]);
        let (status, body, _) = answer(name);
        setup
            .service
            .with(|service| service.refusals.insert(route, vec![(status, body)]));
        let ran = setup.new_computer();
        let refused = ran.refused();
        assert_eq!(refused["code"], code, "{name}");
        assert_eq!(refused["retry_after_s"].as_u64(), wait, "{name}");
        assert_eq!(ran.code, Some(exit), "{name}");
        let message = refused["message"].as_str().unwrap();
        assert!(!message.contains(['[', '_', '`']), "{message}");
    }
}

/// An answer in the middle of an exchange: what it leads to.
#[test]
fn the_recorded_states_lead_to_a_new_code_or_to_a_no() {
    const READ: &str = "GET /v1/adds/:id";
    const SEND: &str = "POST /v1/adds/:id/messages";
    let again = &["add", "add", "taken", "added", "done"][..];
    for (name, route, passed, events) in [
        ("Request expired by alarm", READ, 0, again),
        ("Wrong secret", READ, 0, again),
        (
            "Message out of turn",
            SEND,
            0,
            &["add", "taken", "add", "taken", "added", "done"],
        ),
        (
            "Read the declined state",
            READ,
            1,
            &["add", "taken", "refused"],
        ),
        (
            "Read the ended state",
            READ,
            2,
            &["add", "taken", "refused"],
        ),
    ] {
        let setup = Setup::new(vec![plan(), second()]);
        let (status, mut body, _) = answer(name);
        setup.service.with(|service| {
            let mut answers = vec![(0, Value::Null); passed];
            // The recorded state is about the recorded request, and this run draws its own.
            if body["request_id"].is_string() {
                body["request_id"] = json!("the asked one");
            }
            answers.push((status, body));
            service.refusals.insert(route, answers);
        });
        let ran = setup.new_computer();
        assert_eq!(ran.events(), events, "{name}: {}", ran.stdout);
    }
}

#[test]
fn the_recordings_match_their_checksums() {
    let sums = fs::read_to_string(Path::new(DIR).join("SHA256SUMS")).unwrap();
    assert_eq!(sums.lines().count(), 3);
    for line in sums.lines() {
        let (sum, name) = line.split_once("  ").unwrap();
        let bytes = fs::read(Path::new(DIR).join(name)).unwrap();
        assert_eq!(machine::hash(&bytes), sum, "{name}");
    }
}
