use cortexkit_account_cli::{device_transcript::*, machine::hex};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
pub const SIGNER_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
pub const TARGET_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
pub const REQUEST_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAY";
pub const CHALLENGE_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
pub const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
pub const SEED: [u8; 32] = [7; 32];

// Independent test oracle copied from the published libsodium has_small_order table:
// https://github.com/jedisct1/libsodium/blob/1.0.22-RELEASE/src/libsodium/crypto_scalarmult/curve25519/ref10/x25519_ref10.c#L20-L69
pub const LOW_ORDER_X25519: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

pub fn low_order_encodings() -> Vec<String> {
    LOW_ORDER_X25519
        .iter()
        .flat_map(|s| {
            let last = u8::from_str_radix(&s[62..], 16).unwrap();
            [s.to_string(), format!("{}{:02x}", &s[..62], last | 0x80)]
        })
        .collect()
}

pub fn rendezvous_x25519_key(seed_byte: u8) -> String {
    hex(SigningKey::from_bytes(&[seed_byte; 32])
        .verifying_key()
        .to_montgomery()
        .as_bytes())
}

pub fn unvalidated_rendezvous_fingerprint(x: &str, ed: &str) -> String {
    hex(&Sha256::digest(format!(
        "ck-device-fingerprint-v1|rendezvous|{x}|{ed}"
    )))
}

pub fn public_key() -> String {
    hex(SigningKey::from_bytes(&SEED).verifying_key().as_bytes())
}

pub fn action() -> ActionChallenge {
    serde_json::from_value(json!({
        "challenge_id": CHALLENGE_ID, "nonce": NONCE, "expires_at_ms": "2000000000000",
        "account": ACCOUNT, "lifecycle_generation": "0", "enrollment_id": REQUEST_ID,
        "enrollment_version": "2", "action": "approve", "target_roster": "machine",
        "target_device_id": TARGET_ID,
        "target_approval_fingerprint": MachineApprovalFingerprint::from_ed25519_hex(&public_key()).unwrap().to_hex(),
        "ed25519_pubkey_hex": public_key(), "approver_roster": "machine",
        "approver_device_id": SIGNER_ID, "approver_generation": "3", "actor_key_id": "-",
        "predecessor": null, "transcript": ""
    })).unwrap()
}

pub fn possession() -> PossessionChallenge {
    serde_json::from_value(json!({
        "purpose": "collect", "challenge_id": CHALLENGE_ID, "nonce": NONCE,
        "expires_at_ms": "2000000000000", "account": ACCOUNT, "lifecycle_generation": "4",
        "enrollment_id": REQUEST_ID, "enrollment_version": "2", "target_approval_generation": "5",
        "owner_generation": "6", "target_roster": "machine", "target_device_id": TARGET_ID,
        "target_approval_fingerprint": action().target_approval_fingerprint,
        "ed25519_pubkey_hex": public_key(), "transcript": ""
    }))
    .unwrap()
}

pub fn removal() -> RemovalChallenge {
    serde_json::from_value(json!({
        "challenge_id": CHALLENGE_ID, "nonce": NONCE, "expires_at_ms": "2000000000000",
        "account": ACCOUNT, "lifecycle_generation": "4", "removal_id": REQUEST_ID,
        "removal_version": "7", "action": "authorize", "kind": "revoke", "target_roster": "machine",
        "target_device_id": TARGET_ID, "target_approval_generation": "5",
        "target_approval_fingerprint": action().target_approval_fingerprint,
        "ed25519_pubkey_hex": public_key(), "actor_roster": "machine", "actor_device_id": SIGNER_ID,
        "actor_approval_generation": "3", "actor_key_id": "-", "transcript": ""
    }))
    .unwrap()
}

pub fn merge() -> MergeChallenge {
    serde_json::from_value(json!({
        "challenge_id": CHALLENGE_ID, "nonce": NONCE, "expires_at_ms": "2000000000000",
        "merge_id": REQUEST_ID, "merge_version": "8", "primary_account": ACCOUNT,
        "primary_lifecycle_generation": "4", "secondary_account": TARGET_ID,
        "secondary_lifecycle_generation": "9", "actor_account": ACCOUNT, "actor_roster": "machine",
        "actor_device_id": SIGNER_ID, "actor_approval_generation": "3", "actor_key_id": "-", "transcript": ""
    })).unwrap()
}

pub fn rendezvous_target(c: &mut ActionChallenge) {
    let x = rendezvous_x25519_key(9);
    c.target_roster = "rendezvous".into();
    c.target_device_id = x.clone();
    c.x25519_pubkey_hex = Some(x.clone());
    c.target_approval_fingerprint =
        RendezvousApprovalFingerprint::from_public_keys_hex(&x, &c.ed25519_pubkey_hex)
            .unwrap()
            .to_hex();
}

pub fn build(family: &str, c: Value) -> Result<Vec<u8>, TranscriptError> {
    match family {
        "A" => action_transcript(&serde_json::from_value(c).unwrap(), SIGNER_ID),
        "P" => possession_transcript(&serde_json::from_value(c).unwrap(), &public_key()),
        "D" => removal_transcript(&serde_json::from_value(c).unwrap(), SIGNER_ID),
        "M" => merge_transcript(&serde_json::from_value(c).unwrap(), SIGNER_ID),
        _ => panic!("unknown test family"),
    }
}

fn signed(family: &str, challenge: Value) -> Value {
    let bytes = build(family, challenge.clone()).unwrap();
    let transcript = String::from_utf8(bytes.clone()).unwrap();
    let mut challenge = challenge;
    challenge["transcript"] = json!(transcript);
    json!({
        "family": family, "challenge": challenge, "transcript": transcript,
        "signer_key_id": SIGNER_ID, "seed_hex": hex(&SEED), "public_key_hex": public_key(),
        "signature_hex": hex(&SigningKey::from_bytes(&SEED).sign(&bytes).to_bytes())
    })
}

fn fingerprint(seed: [u8; 32]) -> Value {
    let key = hex(SigningKey::from_bytes(&seed).verifying_key().as_bytes());
    let f = MachineApprovalFingerprint::from_ed25519_hex(&key).unwrap();
    json!({ "seed_hex": hex(&seed), "public_key_hex": key,
        "preimage": format!("ck-device-fingerprint-v1|machine|{key}"),
        "approval_fingerprint_hex": f.to_hex(), "code_digits": f.comparison_code().digits(),
        "comparison_code": f.comparison_code().to_string() })
}

pub fn generate() -> String {
    let mut vectors = Vec::new();
    for verb in ["approve", "cancel"] {
        let mut c = action();
        c.action = verb.into();
        if verb == "cancel" {
            c.predecessor = Some(Predecessor {
                device_id: ACCOUNT.into(),
                approval_generation: "10".into(),
                approval_fingerprint: "ab".repeat(32),
            });
        }
        vectors.push(signed("A", json!(c)));
    }
    let mut cross_roster = action();
    rendezvous_target(&mut cross_roster);
    cross_roster.predecessor = Some(Predecessor {
        device_id: rendezvous_x25519_key(10),
        approval_generation: "11".into(),
        approval_fingerprint: "cd".repeat(32),
    });
    vectors.push(signed("A", json!(cross_roster.clone())));
    for purpose in ["collect", "refresh", "withdraw"] {
        let mut c = possession();
        c.purpose = purpose.into();
        vectors.push(signed("P", json!(c)));
    }
    for verb in ["authorize", "cancel"] {
        let mut c = removal();
        c.action = verb.into();
        vectors.push(signed("D", json!(c)));
    }
    let mut rotation = removal();
    rotation.kind = "rotate-token".into();
    rotation.target_roster = cross_roster.target_roster;
    rotation.target_device_id = cross_roster.target_device_id;
    rotation.target_approval_fingerprint = cross_roster.target_approval_fingerprint;
    rotation.x25519_pubkey_hex = cross_roster.x25519_pubkey_hex;
    vectors.push(signed("D", json!(rotation)));
    vectors.push(signed("M", json!(merge())));

    let original = &vectors[0];
    let mut tampered = original["transcript"].as_str().unwrap().as_bytes().to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    let mut pipe = json!(action());
    pipe["account"] = json!(format!("{ACCOUNT}|"));
    let mut decimal = json!(action());
    decimal["enrollment_version"] = json!("02");
    let mut numeric_decimal = json!(action());
    numeric_decimal["enrollment_version"] = json!(2);
    let mut negatives = json!([
        {"name": "one_bit_tamper", "transcript": String::from_utf8(tampered).unwrap(),
         "public_key_hex": public_key(), "signature_hex": original["signature_hex"], "expected": "verification_failed"},
        {"name": "wrong_domain", "transcript": original["transcript"].as_str().unwrap().replacen("cortexkit-machine-approve|v1", "ck-device-approval-v1", 1),
         "public_key_hex": public_key(), "signature_hex": original["signature_hex"], "expected": "verification_failed"},
        {"name": "pipe_in_field", "family": "A", "challenge": pipe, "expected": "builder_refused"},
        {"name": "noncanonical_decimal", "family": "A", "challenge": decimal, "expected": "builder_refused"},
        {"name": "json_number_for_decimal", "family": "A", "challenge": numeric_decimal, "expected": "decoder_refused"}
    ]).as_array().unwrap().clone();
    for (i, key) in low_order_encodings().iter().enumerate() {
        negatives.push(json!({
            "name": format!("low_order_x25519_f_{i:02}"), "family": "F",
            "input": {"target_roster": "rendezvous", "x25519_pubkey_hex": key, "ed25519_pubkey_hex": public_key()},
            "expected": "low_order_x25519"
        }));
    }
    let mut low_action = action();
    low_action.target_roster = "rendezvous".into();
    low_action.target_device_id = LOW_ORDER_X25519[0].into();
    low_action.x25519_pubkey_hex = Some(low_action.target_device_id.clone());
    low_action.target_approval_fingerprint = unvalidated_rendezvous_fingerprint(
        &low_action.target_device_id,
        &low_action.ed25519_pubkey_hex,
    );
    negatives.push(json!({"name": "low_order_x25519_a", "family": "A", "challenge": low_action, "expected": "low_order_x25519"}));
    let mut low_removal = removal();
    low_removal.target_roster = "rendezvous".into();
    low_removal.target_device_id = LOW_ORDER_X25519[4].into();
    low_removal.x25519_pubkey_hex = Some(low_removal.target_device_id.clone());
    low_removal.target_approval_fingerprint = unvalidated_rendezvous_fingerprint(
        &low_removal.target_device_id,
        &low_removal.ed25519_pubkey_hex,
    );
    negatives.push(json!({"name": "low_order_x25519_d", "family": "D", "challenge": low_removal, "expected": "low_order_x25519"}));
    let leading_zero = (0u32..)
        .find_map(|n| {
            let mut seed = [0u8; 32];
            seed[..4].copy_from_slice(&n.to_be_bytes());
            let f = fingerprint(seed);
            f["code_digits"]
                .as_str()
                .unwrap()
                .starts_with("00")
                .then_some(f)
        })
        .unwrap();
    let document = json!({
        "PROVENANCE": {
            "design_path": "Account service device-approval protocol",
            "revision_line": "Revision 3.2 (clarification only: §7 names the removal and merge control frames and acks",
            "json_scalar_types": "Revision 3.2 §14, Common grammar and binding rules, lines 1639-1645: new generations, versions, sequences and times are canonical decimal JSON strings; JSON numbers are refused.",
            "x25519_key_checks": "Revision 3.2 §14, Key checks in transcripts, lines 1654-1662: refuse exactly the seven libsodium has_small_order encodings after clearing bit 255 (14 encoded keys); no wider point-order or DH test.",
            "x25519_blocklist_source": "https://github.com/jedisct1/libsodium/blob/1.0.22-RELEASE/src/libsodium/crypto_scalarmult/curve25519/ref10/x25519_ref10.c#L20-L69",
            "rendezvous_target_key_source": "ed25519-dalek SigningKey from seed 09 repeated 32 times, VerifyingKey::to_montgomery; predecessor uses seed 0a repeated 32 times",
            "generator_command": "cargo run --locked -p cortexkit-account-cli --example generate_device_approval_vectors > test-vectors/device-approval/machine.json",
            "test_key_notice": "Public deterministic test seeds only. Never use these keys for an account."
        },
        "vectors": vectors, "fingerprints": [fingerprint(SEED), leading_zero], "negatives": negatives
    });
    serde_json::to_string_pretty(&document).unwrap() + "\n"
}
