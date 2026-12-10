#![allow(dead_code)]
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_account_cli::machine::{hex, unhex, Machine};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::TcpStream,
};

pub mod deletion_vectors;
pub mod platform;
pub mod standin;

pub const ACCOUNT: &str = "01K00000000000000000000080";
pub const MACHINE_ID: &str = "01MCC5RM006NDK01XD1WTB7Z1P";
pub const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
pub const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
pub fn key() -> SigningKey {
    SigningKey::from_bytes(&unhex(SEED, 32).unwrap().try_into().unwrap())
}
pub fn machine() -> Machine {
    Machine {
        account: ACCOUNT.into(),
        key_id: Some(MACHINE_ID.into()),
        public_key_hex: PUBLIC.into(),
        label: "Vector workstation".into(),
        vault_key_id: Some("signing:ck-account-machine:1".into()),
        enrollment_jti: None,
        signin_method: None,
    }
}
pub fn vectors() -> Value {
    serde_json::from_str(include_str!("../fixtures/machine-key/vectors.json")).unwrap()
}
/// One recorded observation, reshaped where the device-approval release changed the
/// reply. The vendored fixture stays pinned to the older public contract; the pin test
/// above still checks its bytes, and this function only adapts what a server would now
/// send for the same request.
pub fn observation(name: &str) -> Value {
    let mut found = vectors()["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["name"] == name)
        .unwrap()
        .clone();
    adapt_request(&mut found);
    adapt_reply(&mut found);
    found
}

// The release also amends one request: machine enrollment start sends the platform this
// CLI runs on, and never omits it.
fn adapt_request(observation: &mut Value) {
    if observation["name"] == "enrollment:start" {
        if let Ok(mut request) =
            serde_json::from_str::<Value>(observation["request"]["body"].as_str().unwrap_or("{}"))
        {
            if request.is_object() {
                request["platform"] = json!(test_platform());
                observation["request"]["body"] = json!(request.to_string());
            }
        }
    }
}

pub fn test_platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

// The two amended machine replies, in the shapes the device-approval release freezes:
// completion hands back a short-lived enrollment authorization, and key registration
// answers with a status union.
fn adapt_reply(observation: &mut Value) {
    if observation["reply"]["body"].is_null() {
        return;
    }
    let Ok(mut reply) =
        serde_json::from_str::<Value>(observation["reply"]["body"].as_str().unwrap())
    else {
        return;
    };
    match observation["name"].as_str().unwrap() {
        "enrollment:complete" => {
            if let Some(jwt) = reply.get("jwt").cloned() {
                let mut adapted = serde_json::Map::new();
                adapted.insert("enrollment_authorization".into(), jwt);
                adapted.insert("attestation".into(), reply["attestation"].clone());
                reply = Value::Object(adapted);
            }
        }
        "enroll:accepted" => {
            reply = json!({
                "status": "active",
                "enrollment_id": "01MCC5RM006NDK01XD1WTB7Z1P",
                "key_id": reply["key_id"],
                "created_at_ms": reply["created_at_ms"],
            });
        }
        "recover:accepted-disabled" => {
            reply = json!({
                "status": "active",
                "enrollment_id": "01MCC5RM006NDK01XD1WTB7Z1P",
                "key_id": reply["key_id"],
                "created_at_ms": reply["created_at_ms"],
            });
        }
        _ => {}
    }
    observation["reply"]["body"] = json!(reply.to_string());
}
pub fn body(v: &Value, side: &str) -> Value {
    serde_json::from_str(v[side]["body"].as_str().unwrap()).unwrap()
}
pub fn read_http(stream: &mut TcpStream) -> String {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    loop {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0);
        bytes.extend_from_slice(&buf[..n]);
        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&bytes[..pos]);
            let len = headers
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .map(|(_, v)| v.trim().parse::<usize>().unwrap())
                .unwrap_or(0);
            if bytes.len() >= pos + 4 + len {
                break;
            }
        }
    }
    String::from_utf8(bytes).unwrap()
}
/// Reads one HTTP request, returning `None` when the peer went away before
/// sending anything. A request abandoned at a client deadline can leave an
/// accepted connection with no bytes behind it; that is the timeout working,
/// not a missing request, so the caller can close it and keep serving. A
/// connection that started sending and then stopped still fails, since a
/// truncated request is never expected.
pub fn read_http_or_gone(stream: &mut TcpStream) -> Option<String> {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) if bytes.is_empty() => return None,
            Ok(n) => {
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
                if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&bytes[..pos]);
                    let len = headers
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .map(|(_, v)| v.trim().parse::<usize>().unwrap())
                        .unwrap_or(0);
                    if bytes.len() >= pos + 4 + len {
                        break;
                    }
                }
            }
            // A read timeout is WouldBlock on Unix and TimedOut on Windows.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) && bytes.is_empty() =>
            {
                return None
            }
            Err(error) => panic!("{error}"),
        }
    }
    Some(String::from_utf8(bytes).unwrap())
}
pub fn reply(stream: &mut TcpStream, status: u16, body: &str) {
    write!(stream,"HTTP/1.1 {status} Reply\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
}

pub fn sign_json(payload: &[u8]) -> Value {
    json!({"key_id":"21fe31dfa154a261","public_key_hex":PUBLIC,"signature_hex":hex(&key().sign(payload).to_bytes())})
}

// Fake ck-auth scripts in machine and relay integration tests invoke this helper
// in a subprocess to sign with public test material. No Python crypto package is
// required and even the test private key stays out of filesystem payloads.
// Windows signs directly in the native fixture, so it has no libtest dispatcher.
#[cfg(unix)]
#[test]
#[ignore]
fn vault_signing_subprocess() {
    let mut payload = Vec::new();
    std::io::stdin().read_to_end(&mut payload).unwrap();
    println!("{}", sign_json(&payload));
}
// Signs the payload this process reads on stdin with the module's test machine key, the
// way a real vault signs without exporting anything. Fake ck-auth scripts call it.
// Windows signs directly in the native fixture, so it has no libtest dispatcher.
#[cfg(unix)]
#[test]
#[ignore]
fn sign_with_test_key() {
    let mut payload = Vec::new();
    std::io::stdin().read_to_end(&mut payload).unwrap();
    println!("{}", sign_json(&payload));
}

pub fn signing_script() -> String {
    format!(
        r#"import subprocess
assert args[0] == 'sign'
assert args[1:] == ['--id','signing:ck-account-machine:1','--payload-file','-']
r = subprocess.run([{exe:?}, '--ignored', '--exact', 'support::vault_signing_subprocess', '--nocapture'], input=sys.stdin.buffer.read(), capture_output=True, check=True)
print(next(l for l in r.stdout.decode().splitlines() if l.startswith('{{')))
sys.exit(0)
"#,
        exe = std::env::current_exe().unwrap().to_string_lossy()
    )
}

pub fn account_reply(path: &str, body: &Value) -> Value {
    if path.ends_with("/challenge") {
        let purpose = if path.contains("relay-credential") {
            "relay_credential_mint"
        } else {
            "worker_token"
        };
        let mut payload = json!({"account":ACCOUNT,"key_id":MACHINE_ID,"purpose":purpose,"nonce":URL_SAFE_NO_PAD.encode([5;32]),"issued_at_ms":1800000000000u64,"expires_at_ms":1800000300000u64,"key_fingerprint":"21fe31dfa154a261626bf854046fd2271b7bed4b6abe45aa58877ef47f9721b9","v":1,"kid":"test"});
        for k in ["aud", "request_id", "source"] {
            if let Some(v) = body.get(k) {
                payload[k] = v.clone();
            }
        }
        json!({"challenge":format!("{}.{}",URL_SAFE_NO_PAD.encode(payload.to_string()),URL_SAFE_NO_PAD.encode([2;32])),"expires_at_ms":1800000300000u64})
    } else {
        let challenge = body["challenge"].as_str().unwrap();
        let transcript = if path.ends_with("/token") {
            format!("cortexkit-device-auth|v1|account.cortexkit.io|{ACCOUNT}|{MACHINE_ID}|{challenge}|{}",body["aud"].as_str().unwrap())
        } else {
            format!("cortexkit-relay-credential-mint|v1|account.cortexkit.io|{ACCOUNT}|{MACHINE_ID}|{}|{}|{challenge}",body["source"].as_str().unwrap(),body["request_id"].as_str().unwrap())
        };
        let sig = ed25519_dalek::Signature::from_slice(
            &unhex(body["sig_hex"].as_str().unwrap(), 64).unwrap(),
        )
        .unwrap();
        key()
            .verifying_key()
            .verify_strict(transcript.as_bytes(), &sig)
            .unwrap();
        if path.ends_with("/token") {
            json!({"jwt":"worker.account.jwt"})
        } else {
            json!({"permit":"test.permit"})
        }
    }
}
