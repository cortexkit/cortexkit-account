//! Native stand-ins for the publisher key tests and for the Unix vault scripts
//! used by device approval, machine enrollment, and relay tests.
//! These fixtures check the same argv, stdin, signatures, exit codes, inventory,
//! and payload custody as the Unix scripts; public test keys are never production keys.
#![forbid(unsafe_code)]

#[path = "new_computer_cd.rs"]
mod new_computer_cd;

use cortexkit_account_cli::machine::{hex, unhex};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::{
    fs::{self, OpenOptions},
    io::{BufRead, IsTerminal, Read, Write},
    path::Path,
};

const SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

fn argv_json(args: &[String]) -> String {
    format!(
        "[{}]",
        args.iter()
            .map(|arg| json!(arg).to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn append(path: &Path, line: &str) {
    writeln!(
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap(),
        "{line}"
    )
    .unwrap();
}

/// The key a fixture configured for this vault id, else the one it configured for all ids.
fn signing_key(config: &Value, id: &str) -> SigningKey {
    let seed = config["seeds"][id]
        .as_str()
        .or(config["seed"].as_str())
        .map(|seed| unhex(seed, 32).unwrap().try_into().unwrap())
        .unwrap_or(SEED);
    SigningKey::from_bytes(&seed)
}

fn sign(root: &Path, config: &Value, args: &[String]) {
    assert_eq!(args[0], "sign");
    assert_eq!(args.len(), 5);
    assert_eq!(args[1], "--id");
    assert_eq!(&args[3..], ["--payload-file", "-"]);
    if config["mode"] == "publisher" {
        assert!(
            args[2] == config["credential_id"].as_str().unwrap()
                || args[2] == "signing:ck-account-machine:1"
        );
    } else if config["mode"] == "machine" || config["mode"] == "pair-login" {
        assert!(args[2].starts_with("signing:ck-account-"));
    } else {
        assert_eq!(args[2], "signing:ck-account-machine:1");
    }
    let mut payload = Vec::new();
    std::io::stdin().read_to_end(&mut payload).unwrap();
    if config["only_its_keys"] == true && !keys(root).contains(&args[2]) {
        eprintln!("not_found");
        std::process::exit(1);
    }
    if config["mode"] == "device" {
        let mut log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("signed-payloads"))
            .unwrap();
        log.write_all(&payload).unwrap();
        log.write_all(b"\n").unwrap();
    }
    if config["mode"] == "pair-login" && payload.starts_with(b"cortexkit-machine-approve|") {
        append(
            &root.join("approval-payloads"),
            std::str::from_utf8(&payload).unwrap(),
        );
        if let Some(exit) = config["approval_exit"].as_i64() {
            eprintln!(
                "{}",
                config["approval_stderr"]
                    .as_str()
                    .unwrap_or("fixture diagnostic")
            );
            std::process::exit(exit as i32);
        }
    }
    if matches!(config["mode"].as_str(), Some("machine" | "publisher")) {
        append(
            &root.join("signed-messages.jsonl"),
            &json!(String::from_utf8(payload.clone()).unwrap()).to_string(),
        );
    }
    if let Some(reply) = config["stdout"].as_str() {
        print!("{reply}");
    } else if config["refuse"] != true {
        let key = signing_key(config, &args[2]);
        println!(
            "{}",
            json!({
                "key_id": "21fe31dfa154a261",
                "public_key_hex": hex(key.verifying_key().as_bytes()),
                "signature_hex": hex(&key.sign(&payload).to_bytes()),
            })
        );
    }
    if let Some(stderr) = config["stderr"].as_str() {
        eprint!("{stderr}");
    }
    std::io::stdout().flush().unwrap();
    std::io::stderr().flush().unwrap();
    std::process::exit(config["exit"].as_i64().unwrap_or(0) as i32);
}

fn main() {
    let exe = std::env::current_exe().unwrap();
    let root = exe.parent().unwrap();
    let config: Value =
        serde_json::from_slice(&fs::read(root.join("native-vault.json")).unwrap()).unwrap();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if config["mode"] == "pair-login" && args == ["--version"] {
        append(&root.join("vault-version-calls"), "--version");
        if let Some(version) = config["version"].as_str() {
            println!("{version}");
            return;
        }
        std::process::exit(2);
    }
    if matches!(config["mode"].as_str(), Some("machine" | "publisher")) {
        append(&root.join("argv.jsonl"), &argv_json(&args));
    }
    if args
        .first()
        .is_some_and(|verb| config["no_reply"] == verb.as_str())
    {
        // A caller with a limit stops this process before it can leave its mark.
        std::thread::park_timeout(std::time::Duration::from_secs(30));
        fs::write(root.join("waited-without-a-limit"), "").unwrap();
        std::process::exit(1);
    }
    if args.first().is_some_and(|a| a == "sign") {
        sign(root, &config, &args);
    }
    match config["mode"].as_str().unwrap() {
        "machine" | "mint-metadata" | "publisher" => machine(root, &config, &args),
        "pair-login" if args.first().is_some_and(|arg| arg == "callosum") => {
            if config["codes"].is_object() {
                new_computer_cd::run(root, &config["codes"], &args);
                return;
            }
            callosum(root, &args);
        }
        "pair-login" => machine(root, &config, &args),
        "relay" => relay(root, &config, &args),
        // Without the file this vault answers only `sign`.
        "device" if root.join("vault-ids.json").exists() => {
            let ids: Vec<String> =
                serde_json::from_slice(&fs::read(root.join("vault-ids.json")).unwrap()).unwrap();
            list(&args, ids);
        }
        _ => panic!("unexpected fixture command"),
    }
}

fn callosum(root: &Path, args: &[String]) {
    let path = root.join("callosum-steps.json");
    let mut steps: Vec<Value> = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    if args == ["callosum", "use-shared-permissions", "--account"] {
        append(&root.join("shared-permissions-probes"), &argv_json(args));
        if steps
            .first()
            .is_none_or(|step| step["step"] != "shared-permissions-probe")
        {
            // Fixtures without a shared-permissions probe step simulate an older CLI rejecting it.
            eprintln!("ck-callosum: unexpected argument \"--account\"");
            std::process::exit(1);
        }
    }
    if args.last().is_some_and(|arg| arg == "--check") {
        append(&root.join("shared-permissions-checks"), &argv_json(args));
        if steps
            .first()
            .is_none_or(|step| step["step"] != "shared-permissions-check")
        {
            eprintln!("ck-callosum: unexpected argument \"--check\"");
            std::process::exit(1);
        }
    }
    append(&root.join("callosum-called"), &argv_json(args));
    let step = steps.remove(0);
    let verb = step["step"].as_str().unwrap();
    let mut expected = match verb {
        "devices-list" => vec!["callosum", "devices", "list", "--json"],
        "shared-permissions-probe" => vec!["callosum", "use-shared-permissions", "--account"],
        "shared-permissions-check" => vec![
            "callosum",
            "use-shared-permissions",
            "--account",
            step["account"].as_str().unwrap(),
            "--check",
        ],
        "shared-permissions" => vec![
            "callosum",
            "use-shared-permissions",
            "--account",
            step["account"].as_str().unwrap(),
        ],
        _ => match verb.strip_prefix("computer-add ") {
            Some(step) => vec!["callosum", "computer-add", step],
            None => vec!["callosum", "join", verb],
        },
    };
    if step["with_waiting_date"] == true {
        assert_eq!(step["step"], "status");
        expected.push("--with-waiting-date");
    }
    if let Some(request) = step["enrollment"].as_str() {
        expected.extend(["--enrollment", request]);
    }
    assert_eq!(args, expected);
    if step["track_waits"] == true {
        let waits = fs::read_to_string(root.join("waits")).unwrap_or_default();
        append(
            &root.join("wait-counts-at-status"),
            &waits.lines().count().to_string(),
        );
    }
    if verb == "shared-permissions" {
        fs::write(path, json!(steps).to_string()).unwrap();
        let _lifetime = step["lifetime_socket"].as_str().map(|address| {
            let mut socket = std::net::TcpStream::connect(address).unwrap();
            socket.write_all(&std::process::id().to_be_bytes()).unwrap();
            socket
        });
        if step["terminal"] == true {
            assert!(std::io::stdin().is_terminal());
            assert!(std::io::stdout().is_terminal());
            assert!(std::io::stderr().is_terminal());
        }
        if step["silent"] != true {
            println!("Verify it's you");
            std::io::stdout().flush().unwrap();
            eprintln!("Connected Devices asks to keep its shared permissions.");
        }
        if step["terminal"] == true {
            if step["password_prompt"] == true {
                eprint!("Password: ");
                std::io::stderr().flush().unwrap();
            }
            let mut answer = String::new();
            std::io::stdin().lock().read_line(&mut answer).unwrap();
            assert_eq!(answer.trim(), step["answer"].as_str().unwrap_or("yes"));
        }
        fs::write(root.join("shared-permissions-answered"), "").unwrap();
        std::process::exit(step["exit"].as_i64().unwrap() as i32);
    }
    if step["usage_error"] == true {
        // Connected Devices doesn't know the step, so it doesn't read the input either.
        fs::write(path, json!(steps).to_string()).unwrap();
        if let Some(reply) = step["stdout"].as_str() {
            println!("{reply}");
        }
        eprintln!(
            "{}",
            step["stderr"]
                .as_str()
                .unwrap_or("ck-callosum: unknown join step")
        );
        std::process::exit(step["exit"].as_i64().unwrap() as i32);
    }
    // This waits for the end of the input, so a caller that leaves it open is noticed.
    let mut payload = Vec::new();
    std::io::stdin().read_to_end(&mut payload).unwrap();
    if step["input"].is_null() {
        assert!(payload.is_empty());
    } else {
        assert_eq!(
            serde_json::from_slice::<Value>(&payload).unwrap(),
            step["input"]
        );
    }
    fs::write(path, json!(steps).to_string()).unwrap();
    if let Some(address) = step["release_socket"].as_str() {
        let mut socket = std::net::TcpStream::connect(address).unwrap();
        let mut release = [0];
        socket.read_exact(&mut release).unwrap();
    }
    if step["no_reply"] == true {
        // A caller with a limit stops this process before it can leave its mark.
        std::thread::park_timeout(std::time::Duration::from_secs(30));
        fs::write(root.join("waited-without-a-limit"), "").unwrap();
        std::process::exit(4);
    }
    if step["recorded"].is_object() {
        // Both streams and the exit code exactly as they were recorded.
        print!("{}", step["recorded"]["stdout"].as_str().unwrap());
        eprint!("{}", step["recorded"]["stderr"].as_str().unwrap());
        std::io::stdout().flush().unwrap();
        std::process::exit(step["recorded"]["exit"].as_i64().unwrap() as i32);
    }
    match step["raw_reply"].as_str() {
        Some(raw) => println!("{raw}"),
        None => println!("{}", step["reply"]),
    }
    std::io::stdout().flush().unwrap();
    std::process::exit(step["exit"].as_i64().unwrap() as i32);
}

fn list(args: &[String], ids: impl IntoIterator<Item = String>) {
    assert_eq!(args, ["list", "--json"]);
    let credentials: Vec<_> = ids
        .into_iter()
        .map(|id| json!({"id": id, "state": "active"}))
        .collect();
    println!("{}", json!({"v": 1, "credentials": credentials}));
}

fn publisher_grants(root: &Path, config: &Value) {
    let id = config["credential_id"].as_str().unwrap();
    let mut rows = Vec::new();
    for op in ["read", "sign"] {
        if root.join(format!("grant-{op}")).exists() {
            rows.push(format!(
                "reserved  entorhinal  exact  {id}  {op}  1  1970-01-01 00:00:00"
            ));
        }
    }
    if let Some(others) = config["other_grants"].as_array() {
        rows.extend(others.iter().map(|row| row.as_str().unwrap().to_owned()));
    }
    if rows.is_empty() {
        println!("no grants");
    } else {
        println!("KIND      PRINCIPAL  SELECTOR KIND  SELECTOR      OP    REACHES  GRANTED");
        for row in rows {
            println!("{row}");
        }
    }
}

fn publisher_grant(root: &Path, config: &Value, args: &[String]) {
    let id = config["credential_id"].as_str().unwrap();
    assert_eq!(args.len(), 9);
    assert_eq!(
        &args[0..8],
        &[
            "grant",
            "--principal",
            "reserved:entorhinal",
            "--selector-kind",
            "exact",
            "--selector",
            id,
            "--operation"
        ]
    );
    let op = args[8].as_str();
    assert!(
        op == "read" || op == "sign",
        "unexpected grant operation {op}"
    );
    if config
        .get("fail_grant")
        .is_some_and(|v| v == op || v == "all")
    {
        eprintln!("vault refused grant {op}");
        std::process::exit(1);
    }
    let path = root.join(format!("grant-{op}"));
    assert!(!path.exists(), "duplicate grant");
    fs::write(path, op).unwrap();
}

/// The machine keys that this vault has.
fn keys(root: &Path) -> Vec<String> {
    fs::read(root.join("key-present"))
        .ok()
        .map(|b| serde_json::from_slice(&b).unwrap())
        .unwrap_or_default()
}

fn machine(root: &Path, config: &Value, args: &[String]) {
    let path = root.join("key-present");
    let mut keys = keys(root);
    if let Some(code) = config["codes"]["vault_refuses"][&args[0]].as_i64() {
        eprintln!("error: the vault's own reason");
        std::process::exit(code.try_into().unwrap());
    }
    match args[0].as_str() {
        "grant" if config["mode"] == "pair-login" => {
            assert_eq!(std::io::stdin().read(&mut [0]).unwrap(), 0);
            assert_eq!(
                args,
                [
                    "grant",
                    "--principal",
                    "reserved:callosum",
                    "--selector-kind",
                    "exact",
                    "--selector",
                    &args[6],
                    "--operation",
                    "read"
                ]
            );
            cortexkit_account_cli::machine_signer::machine_key_number(&args[6]).unwrap();
        }
        "grants" if config["mode"] == "publisher" => {
            assert_eq!(args.len(), 1);
            publisher_grants(root, config);
        }
        "grant" if config["mode"] == "publisher" => {
            publisher_grant(root, config, args);
        }
        "list" => list(args, keys),
        "status" => {
            assert_eq!(args, ["status", "--json"]);
            // A vault from before this member leaves it out.
            println!(
                "{}",
                json!({"safety": {"terminal_widening": config["codes"]["terminal_widening"]}})
            );
        }
        "mint-signing-key" => {
            assert_eq!(args.len(), 4);
            assert_eq!(args[1], "--id");
            assert_eq!(args[3], "--operator-sign");
            if let Some(metadata) = config["metadata"].as_str() {
                println!("{metadata}");
                return;
            }
            let publisher = config["mode"] == "publisher";
            if publisher {
                assert_eq!(args[2], config["credential_id"].as_str().unwrap());
            }
            if publisher || args[2].starts_with("signing:ck-account-machine:") {
                assert!(!keys.contains(&args[2]));
                keys.push(args[2].clone());
                fs::write(path, json!(keys).to_string()).unwrap();
                fs::write(root.join("minted"), &args[2]).unwrap();
            } else {
                assert!(args[2].starts_with("signing:ck-account-step-up:"));
            }
            let key = signing_key(config, &args[2]);
            println!(
                "public_key_hex {}\nkey_id 21fe31dfa154a261",
                hex(key.verifying_key().as_bytes())
            );
        }
        "remove" => {
            assert_eq!(args.len(), 3);
            assert_eq!(args[1], "--id");
            if args[2].starts_with("signing:ck-account-step-up:") {
                fs::write(root.join("ephemeral-removed"), &args[2]).unwrap();
            } else {
                cortexkit_account_cli::machine_signer::machine_key_number(&args[2]).unwrap();
                let position = keys.iter().position(|id| id == &args[2]).unwrap();
                keys.remove(position);
                fs::write(path, json!(keys).to_string()).unwrap();
            }
        }
        _ => panic!("unexpected machine fixture command"),
    }
}

fn relay(root: &Path, config: &Value, args: &[String]) {
    let id = format!("relay:{}", config["source"].as_str().unwrap_or("github"));
    append(&root.join("auth.log"), &argv_json(args));
    append(&root.join("order.log"), &format!("auth {}", args.join(" ")));
    let path = root.join("vault.json");
    let mut state: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    match args[0].as_str() {
        "relay-key" => {
            let source = config["source"].as_str().unwrap_or("github");
            assert_eq!(args, ["relay-key", source, &args[2], "--json"]);
            let path = root.join("relay-key-replies.json");
            if !path.exists() {
                // What released `ck-auth` versions print: 0.5.0 and later, or older ones with their help.
                let old = root.join("relay-key-before-050").exists();
                let rest = if old {
                    "\n\nUsage: ck auth"
                } else {
                    "; see `ck auth --help`"
                };
                eprintln!("error: unknown verb 'relay-key'{rest}");
                std::process::exit(1);
            }
            let mut replies: Vec<Value> =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            let reply = replies.remove(0);
            fs::write(path, serde_json::to_vec(&replies).unwrap()).unwrap();
            assert_eq!(reply["verb"], args[2]);
            if let Some(value) = reply.get("reply") {
                println!("{value}");
            }
            if let Some(stderr) = reply["stderr"].as_str() {
                eprintln!("{stderr}");
            }
            std::process::exit(reply["exit"].as_i64().unwrap() as i32);
        }
        "list" => list(args, (state["present"] == true).then_some(id)),
        "grants" if args.len() > 1 => {
            // A ck-auth from before declared grants refuses the option.
            if args != ["grants", "--declared"] || state["declared"].is_null() {
                std::process::exit(2);
            }
            println!("declared grants (last declaration each module presented):");
            println!("MODULE  SELECTOR KIND  SELECTOR      OP    REACHES  FIRST SEEN");
            if state["declared"] == true {
                println!("plexus  exact          {id}  read  1        2026-12-24 20:26:37");
            }
        }
        "grants" => {
            if state["grant"] == true {
                println!(
                    "KIND      PRINCIPAL  SELECTOR KIND  SELECTOR      OP    REACHES  GRANTED"
                );
                println!(
                    "reserved  plexus     exact          {id}  read        1  1970-01-01 00:00:00"
                );
            } else {
                println!("no grants");
            }
        }
        "put" => {
            assert_eq!(&args[1..3], ["--id", &id]);
            let index = args.iter().position(|a| a == "--payload-file").unwrap();
            assert_eq!(args[index + 1], "-");
            let mut secret = String::new();
            std::io::stdin().read_to_string(&mut secret).unwrap();
            assert_eq!(secret, "ckwr_supersecret123");
            println!("{secret}");
            if state["fail_put"] == true {
                eprintln!("vault rejected {secret}");
                std::process::exit(1);
            }
            assert!(state["present"] != true || args.iter().any(|a| a == "--replace"));
            state["present"] = json!(true);
        }
        "grant" | "revoke-grant" => {
            assert_eq!(
                &args[1..],
                [
                    "--principal",
                    "reserved:plexus",
                    "--selector-kind",
                    "exact",
                    "--selector",
                    &id,
                    "--operation",
                    "read"
                ]
            );
            assert!(
                args[0] != "grant" || state["grant"] != true,
                "duplicate grant"
            );
            state["grant"] = json!(args[0] == "grant");
        }
        "remove" => {
            assert_eq!(&args[1..], ["--id", &id]);
            assert_eq!(state["present"], true, "duplicate remove");
            state["present"] = json!(false);
        }
        _ => panic!("unexpected relay fixture command"),
    }
    fs::write(path, state.to_string()).unwrap();
}
