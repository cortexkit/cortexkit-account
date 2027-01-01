//! A stand-in for Connected Devices on a computer that is added with a code. Unlike the scripted
//! one it keeps a state, because a run asks it as often as its codes run out.
//!
//! `codes` in `native-vault.json` says how it behaves, `cd-state.json` is what it knows, and
//! `cd-calls.jsonl` has every call with its arguments and its input.

use super::append;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

fn b64(text: &str) -> String {
    URL_SAFE_NO_PAD.encode(text)
}

fn text(message: &Value) -> String {
    let bytes = URL_SAFE_NO_PAD.decode(message.as_str().unwrap()).unwrap();
    String::from_utf8(bytes).unwrap()
}

fn refuse(exit: i32, code: &str, detail: Value) -> ! {
    println!(
        "{}",
        json!({"error": {"code": code, "message": "fixture", "detail": detail}})
    );
    std::process::exit(exit);
}

fn unknown(line: &str) -> ! {
    eprintln!("{line}");
    std::process::exit(1);
}

pub fn run(root: &Path, config: &Value, args: &[String]) {
    if args[1] == "use-shared-permissions" {
        earlier_work(root, config, &args[2..]);
    }
    let path = root.join("cd-state.json");
    let mut state: Value = fs::read(&path)
        .ok()
        .map(|bytes| serde_json::from_slice(&bytes).unwrap())
        .unwrap_or_else(|| json!({"starts": 0, "live": [], "accepted": false}));
    assert_eq!(&args[..2], ["callosum", "join"]);
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let input: Value = serde_json::from_slice(&input).unwrap_or(Value::Null);
    let args: Vec<&str> = args[2..].iter().map(String::as_str).collect();
    append(
        &root.join("cd-calls.jsonl"),
        &json!({"args": args, "input": input}).to_string(),
    );
    if config["unknown_step"] == args[0] {
        unknown(&format!("ck-callosum: unknown join step '{}'", args[0]));
    }
    let left = state["not_ready"]
        .as_u64()
        .or(config["not_ready"].as_u64())
        .unwrap_or(0);
    if left > 0 {
        state["not_ready"] = json!(left - 1);
        fs::write(&path, state.to_string()).unwrap();
        refuse(4, "not_ready", Value::Null);
    }
    let reply = answer(root, config, &mut state, &args, &input);
    fs::write(&path, state.to_string()).unwrap();
    println!("{reply}");
    std::io::stdout().flush().unwrap();
    std::process::exit(0);
}

/// `earlier_work` is the person's answer, if this computer was in another account before. Without
/// it, this Connected Devices is one that doesn't know the question.
fn earlier_work(root: &Path, config: &Value, args: &[String]) -> ! {
    append(&root.join("cd-work.jsonl"), &json!(args).to_string());
    let Some(says) = config["earlier_work"].as_str() else {
        unknown("ck-callosum: unexpected argument \"--check\"");
    };
    if args.last().is_some_and(|last| last == "--check") {
        let state = match says {
            "nothing" => "in_an_account_with_its_own_work",
            _ => "in_an_account_with_the_work_of_another",
        };
        println!("{}", recorded_check(state, args));
        std::process::exit(0);
    }
    println!("Verify it's you");
    std::process::exit(i32::from(says != "yes"));
}

/// What the real program answered in this state, for the question as it was asked here.
fn recorded_check(state: &str, args: &[String]) -> Value {
    let recorded: Value = serde_json::from_str(include_str!(
        "../fixtures/shared-permissions-check-v1/cases.json"
    ))
    .unwrap();
    let account = match args {
        [_] => "none",
        [flag, _, _] if flag == "--account" => "the_account_to_join_or_in",
        _ => unknown("ck-callosum: unexpected argument"),
    };
    let cases = recorded["cases"].as_array().unwrap();
    let case = cases
        .iter()
        .find(|case| case["state"] == state && case["account"] == account)
        .unwrap();
    case["reply"].clone()
}

fn others(config: &Value, connected: bool) -> Value {
    let rows = config["works_with"].as_array().unwrap().iter().map(|row| {
        // A newer Connected Devices names the fingerprint, too.
        let name = if row.is_object() { &row["name"] } else { row };
        let off = config["off"]
            .as_array()
            .is_some_and(|off| off.contains(name));
        let mut other = json!({"name": name, "connected": connected && !off});
        if row.is_object() {
            other["fingerprint"] = row["fingerprint"].clone();
        }
        other
    });
    rows.collect()
}

/// A message of this computer: the recorded one, or one that names itself.
fn own(config: &Value, name: &str, request: &Value) -> Value {
    match &config["recorded"][name] {
        Value::Null => json!(b64(&format!("{name} {}", request.as_str().unwrap()))),
        recorded => recorded.clone(),
    }
}

/// It names the others as connected although nobody has accepted the account yet.
fn connected_early(config: &Value) -> bool {
    config["connected_early"] == true
}

fn material(config: &Value) -> Value {
    config["material"].clone()
}

fn answer(root: &Path, config: &Value, state: &mut Value, args: &[&str], input: &Value) -> Value {
    let request = input["request"].clone();
    let is_live = |state: &Value| state["live"].as_array().unwrap().contains(&request);
    match args {
        ["status"] => plain_status(state),
        ["status", "--with-new"] => {
            if config["old_status"] == true {
                unknown("ck-callosum: unexpected argument \"--with-new\"");
            }
            if let (Some(code), true) = (config["join_refused"].as_str(), state["accepted"] == true)
            {
                refuse(3, code, Value::Null);
            }
            // The join that goes with the approval takes this many looks.
            let left = state["join_takes"]
                .as_u64()
                .or(config["join_takes"].as_u64())
                .unwrap_or(0);
            if left > 0 {
                state["join_takes"] = json!(left - 1);
                return json!({"state": "none"});
            }
            let mut status = plain_status(state);
            status["new_needs_confirm"] =
                json!(config["confirm"].is_string() && state["confirmed"] != true);
            if state["stored"].is_string() {
                let accepted = state["accepted"] == true;
                let waits = state["waits_until_ms"].clone();
                status["works_with"] = others(
                    config,
                    connected_early(config) || (accepted && waits.is_null()),
                );
                status["waits_until_ms"] = waits;
                status["accepted"] = json!(accepted);
            }
            status
        }
        ["copy"] => json!({}),
        ["cancel"] => json!({}),
        ["material"] => match state["joined"]["account"].as_str() {
            Some(account) => refuse(3, "already_joined", json!({"account_id": account})),
            None => material(config),
        },
        ["new-start"] => {
            assert_eq!(input["name"], config["name"]);
            assert_eq!(input["machine_key_id"], config["machine_key_id"]);
            assert_eq!(input["machine_public_key"], config["machine_public_key"]);
            assert_eq!(input["system"], config["material"]["platform"]);
            assert!(input["connect_only"].is_boolean());
            if config["hang_at_start"] == true {
                fs::write(root.join("hangs"), "").unwrap();
                std::thread::park_timeout(std::time::Duration::from_secs(60));
            }
            // Only the end of the request at the service makes room for another one.
            if state["stored"].is_string() && state["joined"].is_null() {
                refuse(3, "approval_stored", Value::Null);
            }
            if let Some(refusal) = config["start_refusal"].as_object() {
                refuse(
                    3,
                    refusal["code"].as_str().unwrap(),
                    refusal["detail"].clone(),
                );
            }
            match config["confirm"].as_str() {
                Some("no") => refuse(3, "not_confirmed", Value::Null),
                Some(_) => state["confirmed"] = json!(true),
                None => {}
            }
            let starts = state["starts"].as_u64().unwrap() + 1;
            if config["too_many_after"]
                .as_u64()
                .is_some_and(|n| starts > n)
            {
                refuse(3, "too_many_codes", json!({"retry_after_s": 2400}));
            }
            state["starts"] = json!(starts);
            state["live"].as_array_mut().unwrap().push(request.clone());
            json!({"m0": own(config, "m0", &request),
                "material": material(config)})
        }
        ["new-code"] => {
            assert!(is_live(state));
            let find = input["find"].as_str().unwrap();
            let code = &config["screen"][find];
            json!({"digits": code["digits"], "qr": code["qr"], "expires_at_ms": 1})
        }
        ["new-message"] => {
            let recorded = &config["recorded"]["m1"];
            let right = if recorded.is_null() {
                text(&input["m1"]) == "right"
            } else {
                input["m1"] == *recorded
            };
            if !is_live(state) || !right {
                return json!({"used_up": true});
            }
            json!({"m2": own(config, "m2", &request)})
        }
        ["new-approval"] => {
            assert!(is_live(state));
            let recorded = &config["recorded"]["m3"];
            if !recorded.is_null() {
                assert_eq!(input["m3"], *recorded);
            } else if text(&input["m3"]) == "no" {
                return json!({"declined": true});
            }
            state["stored"] = request.clone();
            state["waits_until_ms"] = config["waits_until_ms"].clone();
            if config["hang_at_approval"] == true {
                fs::write(root.join("cd-state.json"), state.to_string()).unwrap();
                fs::write(root.join("hangs"), "").unwrap();
                std::thread::park_timeout(std::time::Duration::from_secs(60));
            }
            if config["lost_approval"] == true && state["lost_approval"].is_null() {
                // It is stored, and only the answer doesn't come.
                state["lost_approval"] = json!(true);
                fs::write(root.join("cd-state.json"), state.to_string()).unwrap();
                std::process::exit(9);
            }
            let mut reply = json!({"m4": own(config, "m4", &request),
                "account": config["account"], "by": config["by"],
                "works_with": others(config, connected_early(config)),
                "waits_until_ms": config["waits_until_ms"]});
            if !config["by_fingerprint"].is_null() {
                reply["by_fingerprint"] = config["by_fingerprint"].clone();
            }
            reply
        }
        ["new-stop"] => {
            let live = state["live"].as_array_mut().unwrap();
            live.retain(|one| *one != request);
            assert!(input["ended"].is_null() || input["ended"] == true);
            if input["ended"] == true && state["stored"] == request {
                state["stored"] = Value::Null;
            }
            json!({})
        }
        ["leave"] => {
            assert_eq!(*input, json!({}));
            let reason = |reason: &str| json!({ "reason": reason });
            match config["leave"].as_str() {
                Some(says @ ("not_confirmed" | "not_in_account")) => {
                    refuse(3, "join_refused", reason(says));
                }
                Some("not_running") => refuse(4, "not_running", Value::Null),
                Some("too_many_tries") => refuse(
                    4,
                    "fed_target_unavailable",
                    json!({"cloud_code": "rate_limited", "http_status": 429, "retry_after_s": 421}),
                ),
                Some("lost_before") => std::process::exit(9),
                Some("hang") => {
                    fs::write(root.join("hangs"), "").unwrap();
                    std::thread::park_timeout(std::time::Duration::from_secs(60));
                }
                _ => {}
            }
            if state["stored"].is_null() && state["joined"].is_null() {
                refuse(3, "join_refused", reason("not_in_account"));
            }
            for member in ["stored", "joined", "waits_until_ms"] {
                state[member] = Value::Null;
            }
            state["accepted"] = json!(false);
            if config["leave"] == "lost" {
                fs::write(root.join("cd-state.json"), state.to_string()).unwrap();
                std::process::exit(9);
            }
            json!({"left": config["account"]})
        }
        ["proofs"] => {
            assert_eq!(request, state["stored"], "proofs only for the approved run");
            if config["recorded"]["proofs"].is_object() {
                return config["recorded"]["proofs"].clone();
            }
            json!({"device_ed25519_sig_hex": "11".repeat(64), "device_x25519_proof_hex": "22".repeat(32)})
        }
        ["adopt"] => {
            let view = &input["enrollment"];
            let already_saved = state["joined"]["request"] == view["enrollment_id"];
            state["joined"] = json!({"request": view["enrollment_id"], "account": view["account"]});
            state["waits_until_ms"] = Value::Null;
            json!({"enrollment_id": view["enrollment_id"], "already_saved": already_saved})
        }
        ["new-accept"] => {
            assert_eq!(request, state["stored"]);
            if config["over"] == true {
                refuse(3, "over", Value::Null);
            }
            state["accepted"] = json!(config["yes_gets_lost"] != true);
            json!({"accepted": true})
        }
        other => panic!("unexpected step {other:?}"),
    }
}

fn plain_status(state: &Value) -> Value {
    match state["joined"]["account"].as_str() {
        Some(account) => json!({"state": "active", "account": account,
            "enrollment_id": state["joined"]["request"]}),
        None => json!({"state": "none"}),
    }
}
