#[path = "support/device_vectors.rs"]
mod device_vectors;

use cortexkit_account_cli::device_scalar::Grammar;
use cortexkit_account_cli::device_transcript::*;
use device_vectors::*;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::{json, Value};

fn frozen() -> Value {
    serde_json::from_slice(&std::fs::read(vector_path()).unwrap()).unwrap()
}

fn vector_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/device-approval/machine.json")
}

fn decode(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn frozen_vectors_byte_equal_generator() {
    assert_eq!(std::fs::read(vector_path()).unwrap(), generate().as_bytes());
}

#[test]
fn ring_verifies_every_frozen_transcript() {
    for v in frozen()["vectors"].as_array().unwrap() {
        let transcript = build(v["family"].as_str().unwrap(), v["challenge"].clone()).unwrap();
        assert_eq!(transcript, v["transcript"].as_str().unwrap().as_bytes());
        assert!(!transcript.ends_with(b"|") && !transcript.ends_with(b"\n"));
        UnparsedPublicKey::new(&ED25519, decode(v["public_key_hex"].as_str().unwrap()))
            .verify(&transcript, &decode(v["signature_hex"].as_str().unwrap()))
            .unwrap();
    }
}

#[test]
fn frozen_negatives_are_rejected() {
    for v in frozen()["negatives"].as_array().unwrap() {
        match v["expected"].as_str().unwrap() {
            "verification_failed" => assert!(
                UnparsedPublicKey::new(&ED25519, decode(v["public_key_hex"].as_str().unwrap()))
                    .verify(
                        v["transcript"].as_str().unwrap().as_bytes(),
                        &decode(v["signature_hex"].as_str().unwrap())
                    )
                    .is_err(),
                "{}",
                v["name"]
            ),
            "builder_refused" => {
                assert!(build(v["family"].as_str().unwrap(), v["challenge"].clone()).is_err())
            }
            "decoder_refused" => assert!(!decodes(
                v["family"].as_str().unwrap(),
                &v["challenge"].to_string()
            )),
            "low_order_x25519" => {
                let result = if v["family"] == "F" {
                    RendezvousApprovalFingerprint::from_public_keys_hex(
                        v["input"]["x25519_pubkey_hex"].as_str().unwrap(),
                        v["input"]["ed25519_pubkey_hex"].as_str().unwrap(),
                    )
                    .map(|_| ())
                } else {
                    build(v["family"].as_str().unwrap(), v["challenge"].clone()).map(|_| ())
                };
                assert_eq!(
                    result,
                    Err(TranscriptError::LowOrderX25519TargetKey),
                    "{}",
                    v["name"]
                );
            }
            _ => panic!("unknown negative expectation"),
        }
    }
}

#[test]
fn action_field_order_is_frozen() {
    let c = action();
    let expected = format!(
        "cortexkit-machine-approve|v1|account.cortexkit.io|{ACCOUNT}|0|machine|{REQUEST_ID}|2|{TARGET_ID}|{}|-|-|-|machine|{SIGNER_ID}|3|-|{CHALLENGE_ID}|{NONCE}|2000000000000",
        c.target_approval_fingerprint
    );
    assert_eq!(
        action_transcript(&c, SIGNER_ID).unwrap(),
        expected.as_bytes()
    );
}

#[test]
fn null_predecessor_is_three_dashes() {
    let c = action();
    let transcript = String::from_utf8(action_transcript(&c, SIGNER_ID).unwrap()).unwrap();
    assert!(transcript.contains(&format!(
        "|{}|-|-|-|machine|",
        c.target_approval_fingerprint
    )));
}

#[test]
fn predecessor_tuple_uses_target_roster_and_order() {
    for rendezvous in [false, true] {
        let mut c = action();
        if rendezvous {
            rendezvous_target(&mut c);
        }
        let id = if rendezvous {
            "33".repeat(32)
        } else {
            ACCOUNT.into()
        };
        c.predecessor = Some(Predecessor {
            device_id: id.clone(),
            approval_generation: "10".into(),
            approval_fingerprint: "ab".repeat(32),
        });
        let bytes = String::from_utf8(action_transcript(&c, SIGNER_ID).unwrap()).unwrap();
        assert!(bytes.contains(&format!("|{id}|10|{}|machine|", "ab".repeat(32))));
        c.predecessor.as_mut().unwrap().device_id = if rendezvous {
            ACCOUNT.into()
        } else {
            "33".repeat(32)
        };
        assert!(action_transcript(&c, SIGNER_ID).is_err());
        for (field, bad) in [
            ("device_id", "|"),
            ("approval_generation", "00"),
            ("approval_generation", "0"),
            ("approval_fingerprint", "|"),
        ] {
            let mut value = json!(action());
            value["predecessor"] = json!({"device_id": ACCOUNT, "approval_generation": "1", "approval_fingerprint": "ab".repeat(32)});
            value["predecessor"][field] = json!(bad);
            assert!(build("A", value).is_err(), "{field}");
        }
    }
}

fn bad_action(field: &str, bad: &str) -> TranscriptError {
    let mut c = json!(action());
    c[field] = json!(bad);
    build("A", c).unwrap_err()
}

#[test]
fn every_scalar_is_validated_without_trimming_or_escaping() {
    for (family, c) in [
        ("A", json!(action())),
        ("P", json!(possession())),
        ("D", json!(removal())),
        ("M", json!(merge())),
    ] {
        for (field, value) in c.as_object().unwrap() {
            if !value.is_string() || field == "transcript" {
                continue;
            }
            for bad in [
                "|".to_owned(),
                format!(" {}", value.as_str().unwrap()),
                format!("{}\n", value.as_str().unwrap()),
            ] {
                let mut altered = c.clone();
                altered[field] = json!(bad);
                assert!(build(family, altered).is_err(), "{family}.{field}");
            }
        }
        let mut altered = c.clone();
        altered["transcript"] = json!("untrusted|server|bytes\n");
        assert_eq!(build(family, altered).unwrap(), build(family, c).unwrap());
    }
}

#[test]
fn ulids_are_uppercase_canonical_and_bounded() {
    for s in [
        "",
        "01arz3ndektsv4rrffq69g5fav",
        "81ARZ3NDEKTSV4RRFFQ69G5FAV",
        "01ARZ3NDEKTSV4RRFFQ69G5FAI",
        "01ARZ3NDEKTSV4RRFFQ69G5FAL",
        "01ARZ3NDEKTSV4RRFFQ69G5FAO",
        "01ARZ3NDEKTSV4RRFFQ69G5FAU",
        "01ARZ3NDEKTSV4RRFFQ69G5FA",
        "01ARZ3NDEKTSV4RRFFQ69G5FAVV",
    ] {
        assert!(matches!(
            bad_action("account", s),
            TranscriptError::InvalidField {
                grammar: Grammar::Ulid,
                ..
            }
        ));
    }
    for s in ["00000000000000000000000000", "7ZZZZZZZZZZZZZZZZZZZZZZZZZ"] {
        let mut c = action();
        c.account = s.into();
        action_transcript(&c, SIGNER_ID).unwrap();
    }
}

#[test]
fn hex_keys_and_fingerprints_are_exact_lowercase_hex() {
    for s in [
        "".into(),
        "a".repeat(63),
        "a".repeat(65),
        "AB".repeat(32),
        "gg".repeat(32),
        format!("{}|", "a".repeat(63)),
    ] {
        assert!(matches!(
            bad_action("target_approval_fingerprint", &s),
            TranscriptError::InvalidField {
                grammar: Grammar::LowerHex32,
                ..
            }
        ));
        assert!(MachineApprovalFingerprint::from_ed25519_hex(&s).is_err());
    }
    assert!(MachineApprovalFingerprint::from_ed25519_hex(&"00".repeat(32)).is_err());
    let mut c = action();
    c.target_approval_fingerprint = "00".repeat(32);
    assert_eq!(
        action_transcript(&c, SIGNER_ID),
        Err(TranscriptError::FingerprintMismatch)
    );
    rendezvous_target(&mut c);
    for bad in ["AB".repeat(32), "a".repeat(63), "|".into()] {
        c.x25519_pubkey_hex = Some(bad);
        assert!(action_transcript(&c, SIGNER_ID).is_err());
    }
}

#[test]
fn all_decimals_are_canonical_safe_integers_with_positive_generations() {
    for (family, c) in [
        ("A", json!(action())),
        ("P", json!(possession())),
        ("D", json!(removal())),
        ("M", json!(merge())),
    ] {
        for field in
            c.as_object().unwrap().keys().filter(|k| {
                k.ends_with("generation") || k.ends_with("version") || k.ends_with("_ms")
            })
        {
            for bad in [
                "",
                "00",
                "01",
                "+1",
                "-1",
                "1.0",
                "1e3",
                "9007199254740992",
                "18446744073709551616",
                " 1",
                "1 ",
                "١",
            ] {
                let mut altered = c.clone();
                altered[field] = json!(bad);
                assert!(build(family, altered).is_err(), "{family}.{field}={bad}");
            }
            let mut altered = c.clone();
            altered[field] = json!("9007199254740991");
            build(family, altered).unwrap();
            let mut altered = c.clone();
            altered[field] = json!("0");
            let zero_allowed = field.contains("lifecycle") || field.ends_with("_ms");
            assert_eq!(
                build(family, altered).is_ok(),
                zero_allowed,
                "{family}.{field}"
            );
        }
    }
}

#[test]
fn nonces_are_canonical_unpadded_base64url_32_bytes() {
    for bad in [
        "A".repeat(42),
        "A".repeat(44),
        format!("{NONCE}="),
        format!("{}B", "A".repeat(42)),
        format!("{}+", "A".repeat(42)),
        format!("{}/", "A".repeat(42)),
        "é".repeat(22),
    ] {
        assert!(matches!(
            bad_action("nonce", &bad),
            TranscriptError::InvalidField {
                grammar: Grammar::Nonce,
                ..
            }
        ));
    }
    let mut c = action();
    c.nonce = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [255; 32]);
    action_transcript(&c, SIGNER_ID).unwrap();
}

#[test]
fn domains_rosters_kinds_and_local_signers_are_bound() {
    assert!(matches!(
        bad_action("target_roster", "phone"),
        TranscriptError::InvalidField {
            grammar: Grammar::Roster,
            ..
        }
    ));
    assert!(matches!(
        bad_action("action", "authorize"),
        TranscriptError::InvalidField {
            grammar: Grammar::Action,
            ..
        }
    ));
    assert!(matches!(
        bad_action("actor_key_id", SIGNER_ID),
        TranscriptError::InvalidField {
            grammar: Grammar::ComputerActorKeyId,
            ..
        }
    ));
    assert!(action_transcript(&action(), TARGET_ID).is_err());
    assert!(action_transcript(&action(), "invalid").is_err());
    let mut c = action();
    c.approver_roster = "rendezvous".into();
    c.approver_device_id = "22".repeat(32);
    assert!(action_transcript(&c, SIGNER_ID).is_err());
    let mut c = possession();
    c.purpose = "approve".into();
    assert!(possession_transcript(&c, &public_key()).is_err());
    assert!(possession_transcript(&possession(), "invalid").is_err());
    let other_key = cortexkit_account_cli::machine::hex(
        ed25519_dalek::SigningKey::from_bytes(&[8; 32])
            .verifying_key()
            .as_bytes(),
    );
    assert!(possession_transcript(&possession(), &other_key).is_err());
    let mut rdv = action();
    rendezvous_target(&mut rdv);
    let mut c = possession();
    c.target_roster = rdv.target_roster.clone();
    c.target_device_id = rdv.target_device_id.clone();
    c.target_approval_fingerprint = rdv.target_approval_fingerprint.clone();
    c.x25519_pubkey_hex = rdv.x25519_pubkey_hex.clone();
    assert!(possession_transcript(&c, &public_key()).is_err());
    let mut c = removal();
    c.kind = "rotate-token".into();
    assert!(removal_transcript(&c, SIGNER_ID).is_err());
    c.target_roster = rdv.target_roster;
    c.target_device_id = rdv.target_device_id;
    c.target_approval_fingerprint = rdv.target_approval_fingerprint;
    c.x25519_pubkey_hex = rdv.x25519_pubkey_hex;
    removal_transcript(&c, SIGNER_ID).unwrap();
    c.kind = "rotate".into();
    assert!(removal_transcript(&c, SIGNER_ID).is_err());
    c.action = "approve".into();
    assert!(removal_transcript(&c, SIGNER_ID).is_err());
    let mut c = merge();
    c.actor_account = CHALLENGE_ID.into();
    assert!(merge_transcript(&c, SIGNER_ID).is_err());
    c.actor_account = c.secondary_account.clone();
    merge_transcript(&c, SIGNER_ID).unwrap();
}

fn ed25519_public(seed: u8) -> String {
    cortexkit_account_cli::machine::hex(
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .as_bytes(),
    )
}

// A new computer joining both rosters: its Connected Devices keys as the target, and
// its vault key in `machine`.
fn pair_target(c: &mut ActionChallenge) {
    let x = rendezvous_x25519_key(9);
    let machine = ed25519_public(6);
    c.target_roster = "pair".into();
    c.target_device_id = x.clone();
    c.x25519_pubkey_hex = Some(x.clone());
    c.target_approval_fingerprint =
        PairApprovalFingerprint::from_public_keys_hex(&machine, &x, &c.ed25519_pubkey_hex)
            .unwrap()
            .to_hex();
    c.machine = Some(PairMachine {
        key_id: TARGET_ID.into(),
        ed25519_pubkey_hex: machine,
    });
}

#[test]
fn a_pair_challenge_is_checked_against_all_three_of_its_own_keys() {
    let mut c = action();
    pair_target(&mut c);
    let text = String::from_utf8(action_transcript(&c, SIGNER_ID).unwrap()).unwrap();
    // The approve transcript keeps its shape for a pair: the pair roster, the Connected
    // Devices X25519 key as the target id, the pair fingerprint, and no predecessor.
    assert!(text.contains(&format!(
        "|{}|pair|{}|{}|{}|{}|-|-|-|",
        c.lifecycle_generation,
        REQUEST_ID,
        c.enrollment_version,
        c.target_device_id,
        c.target_approval_fingerprint
    )));

    let mut other_vault_key = c.clone();
    other_vault_key.machine.as_mut().unwrap().ed25519_pubkey_hex = ed25519_public(5);
    assert_eq!(
        action_transcript(&other_vault_key, SIGNER_ID),
        Err(TranscriptError::FingerprintMismatch)
    );

    let mut no_vault_key = c.clone();
    no_vault_key.machine = None;
    assert!(action_transcript(&no_vault_key, SIGNER_ID).is_err());

    let mut shared_key = c.clone();
    shared_key.machine.as_mut().unwrap().ed25519_pubkey_hex = c.ed25519_pubkey_hex.clone();
    assert!(action_transcript(&shared_key, SIGNER_ID).is_err());

    let mut with_predecessor = c.clone();
    with_predecessor.predecessor = Some(Predecessor {
        device_id: c.target_device_id.clone(),
        approval_generation: "1".into(),
        approval_fingerprint: "ab".repeat(32),
    });
    assert_eq!(
        action_transcript(&with_predecessor, SIGNER_ID),
        Err(TranscriptError::ContextMismatch("predecessor"))
    );

    let mut rendezvous_with_vault_key = action();
    rendezvous_target(&mut rendezvous_with_vault_key);
    rendezvous_with_vault_key.machine = c.machine.clone();
    assert_eq!(
        action_transcript(&rendezvous_with_vault_key, SIGNER_ID),
        Err(TranscriptError::ContextMismatch("machine"))
    );
}

#[test]
fn a_pair_challenge_member_is_closed_and_never_null() {
    let mut c = action();
    pair_target(&mut c);
    let mut value = serde_json::to_value(&c).unwrap();
    assert!(serde_json::from_value::<ActionChallenge>(value.clone()).is_ok());
    value["machine"]["label"] = json!("extra");
    assert!(serde_json::from_value::<ActionChallenge>(value.clone()).is_err());
    value["machine"] = Value::Null;
    assert!(serde_json::from_value::<ActionChallenge>(value).is_err());
}

#[test]
fn removals_never_name_a_pair_and_a_pair_possession_proves_only_the_vault_key() {
    let mut pair = action();
    pair_target(&mut pair);
    let mut c = possession();
    c.target_roster = "pair".into();
    c.target_device_id = pair.target_device_id.clone();
    c.target_approval_fingerprint = pair.target_approval_fingerprint.clone();
    c.x25519_pubkey_hex = pair.x25519_pubkey_hex.clone();
    assert!(possession_transcript(&c, &public_key()).is_err());
    c.machine = pair.machine.clone();
    let vault_key = pair.machine.as_ref().unwrap().ed25519_pubkey_hex.clone();
    possession_transcript(&c, &vault_key).unwrap();
    assert_eq!(c.target_ed25519_hex(), Some(vault_key.as_str()));
    // The Connected Devices Ed25519 key is the target's, but never this computer's to sign.
    assert!(possession_transcript(&c, &public_key()).is_err());
    let mut c = removal();
    c.target_roster = "pair".into();
    c.target_device_id = pair.target_device_id.clone();
    c.target_approval_fingerprint = pair.target_approval_fingerprint.clone();
    c.x25519_pubkey_hex = pair.x25519_pubkey_hex;
    assert!(removal_transcript(&c, SIGNER_ID).is_err());
}

#[test]
fn low_order_x25519_refusal_set_is_exact() {
    let keys = low_order_encodings();
    let ed25519 = public_key();
    assert_eq!(
        keys.iter().collect::<std::collections::BTreeSet<_>>().len(),
        14
    );
    for key in &keys {
        assert_eq!(
            RendezvousApprovalFingerprint::from_public_keys_hex(key, &ed25519),
            Err(TranscriptError::LowOrderX25519TargetKey),
            "{key}"
        );
        let mut c = action();
        c.target_roster = "rendezvous".into();
        c.target_device_id = key.clone();
        c.x25519_pubkey_hex = Some(key.clone());
        c.target_approval_fingerprint =
            unvalidated_rendezvous_fingerprint(key, &c.ed25519_pubkey_hex);
        assert_eq!(
            action_transcript(&c, SIGNER_ID),
            Err(TranscriptError::LowOrderX25519TargetKey)
        );
        let mut c = removal();
        c.target_roster = "rendezvous".into();
        c.target_device_id = key.clone();
        c.x25519_pubkey_hex = Some(key.clone());
        c.target_approval_fingerprint =
            unvalidated_rendezvous_fingerprint(key, &c.ed25519_pubkey_hex);
        assert_eq!(
            removal_transcript(&c, SIGNER_ID),
            Err(TranscriptError::LowOrderX25519TargetKey)
        );
    }
    for key in &keys {
        let bytes = decode(key);
        for bit in 0..256 {
            let mut neighbor = bytes.clone();
            neighbor[bit / 8] ^= 1 << (bit % 8);
            let neighbor = cortexkit_account_cli::machine::hex(&neighbor);
            let result = RendezvousApprovalFingerprint::from_public_keys_hex(&neighbor, &ed25519);
            if keys.contains(&neighbor) {
                assert_eq!(
                    result,
                    Err(TranscriptError::LowOrderX25519TargetKey),
                    "{neighbor}"
                );
            } else {
                assert!(result.is_ok(), "{neighbor}: {result:?}");
            }
        }
    }
}

#[test]
fn x25519_top_bit_alias_is_refused() {
    let mut key = [0; 32];
    key[31] = 0x80;
    assert_eq!(
        RendezvousApprovalFingerprint::from_public_keys_hex(
            &cortexkit_account_cli::machine::hex(&key),
            &public_key()
        ),
        Err(TranscriptError::LowOrderX25519TargetKey)
    );
}

#[test]
fn x25519_single_bit_neighbor_is_accepted() {
    let mut key = [0; 32];
    key[0] = 2;
    RendezvousApprovalFingerprint::from_public_keys_hex(
        &cortexkit_account_cli::machine::hex(&key),
        &public_key(),
    )
    .unwrap();
}

#[test]
fn shared_refusal_rows_pin_all_fourteen_x25519_encodings() {
    let doc = frozen();
    let actual: std::collections::BTreeSet<_> = doc["negatives"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["family"] == "F" && v["expected"] == "low_order_x25519")
        .map(|v| v["input"]["x25519_pubkey_hex"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(actual, low_order_encodings().into_iter().collect());
    for v in doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["challenge"]["target_roster"] == "rendezvous")
    {
        assert_eq!(
            v["challenge"]["x25519_pubkey_hex"],
            rendezvous_x25519_key(9)
        );
        assert!(!actual.contains(v["challenge"]["x25519_pubkey_hex"].as_str().unwrap()));
    }
}

fn decodes(family: &str, raw: &str) -> bool {
    match family {
        "A" => serde_json::from_str::<ActionChallenge>(raw).is_ok(),
        "P" => serde_json::from_str::<PossessionChallenge>(raw).is_ok(),
        "D" => serde_json::from_str::<RemovalChallenge>(raw).is_ok(),
        "M" => serde_json::from_str::<MergeChallenge>(raw).is_ok(),
        _ => unreachable!(),
    }
}

#[test]
fn challenge_json_is_closed_required_and_string_typed() {
    for (family, c) in [
        ("A", json!(action())),
        ("P", json!(possession())),
        ("D", json!(removal())),
        ("M", json!(merge())),
    ] {
        let mut extra = c.clone();
        extra["unknown"] = json!(false);
        assert!(!decodes(family, &extra.to_string()));
        let duplicate = format!("{{\"nonce\":\"{NONCE}\",{}", &c.to_string()[1..]);
        assert!(!decodes(family, &duplicate));
        for field in c.as_object().unwrap().keys() {
            let mut missing = c.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(!decodes(family, &missing.to_string()), "{family}.{field}");
            if field != "predecessor" {
                let mut numeric = c.clone();
                numeric[field] = json!(1);
                assert!(!decodes(family, &numeric.to_string()));
            }
        }
        if family != "M" {
            let mut null_key = c.clone();
            null_key["x25519_pubkey_hex"] = Value::Null;
            assert!(!decodes(family, &null_key.to_string()));
            let mut extra_key = c.clone();
            extra_key["x25519_pubkey_hex"] = json!("22".repeat(32));
            assert!(build(family, extra_key).is_err());
        }
    }
    for predecessor in [
        json!({}),
        json!({"device_id": ACCOUNT, "approval_generation": "1"}),
        json!({"device_id": ACCOUNT, "approval_generation": 1, "approval_fingerprint": "ab".repeat(32)}),
        json!({"device_id": ACCOUNT, "approval_generation": "1", "approval_fingerprint": "ab".repeat(32), "roster": "machine"}),
    ] {
        let mut c = json!(action());
        c["predecessor"] = predecessor;
        assert!(!decodes("A", &c.to_string()));
    }
    let mut c = action();
    rendezvous_target(&mut c);
    c.x25519_pubkey_hex = None;
    assert!(action_transcript(&c, SIGNER_ID).is_err());
}

#[test]
fn fingerprints_match_ring_and_preserve_leading_zero_codes() {
    let doc = frozen();
    let values = doc["fingerprints"].as_array().unwrap();
    assert!(values[1]["code_digits"].as_str().unwrap().starts_with("00"));
    for v in values {
        let f = MachineApprovalFingerprint::from_ed25519_hex(v["public_key_hex"].as_str().unwrap())
            .unwrap();
        let digest = ring::digest::digest(
            &ring::digest::SHA256,
            v["preimage"].as_str().unwrap().as_bytes(),
        );
        assert_eq!(
            cortexkit_account_cli::machine::hex(digest.as_ref()),
            f.to_hex()
        );
        assert_eq!(f.to_hex(), v["approval_fingerprint_hex"]);
        assert_eq!(f.comparison_code().digits(), v["code_digits"]);
        assert_eq!(f.comparison_code().to_string(), v["comparison_code"]);
        assert_eq!(f.comparison_code().digits().len(), 12);
        assert_ne!(
            f.to_hex(),
            cortexkit_account_cli::machine::hex(
                ring::digest::digest(
                    &ring::digest::SHA256,
                    &decode(v["public_key_hex"].as_str().unwrap())
                )
                .as_ref()
            )
        );
    }
}
