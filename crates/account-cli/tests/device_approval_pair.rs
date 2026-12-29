//! The computer-pair approval rules checked against the server's own published
//! vectors (`fixtures/device-approval-pair/`, copied unchanged from the tag named in
//! its `SOURCE`). The fingerprint and approve/cancel bytes must match the server's
//! byte for byte, or a person would approve a code the server never computed.

use cortexkit_account_cli::device_transcript::*;
use cortexkit_account_cli::notice::TargetPresentation;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn fixture_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/device-approval-pair")
}

fn fixture(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(fixture_dir().join(name)).unwrap()).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is a string"))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn email_pair_shows_the_service_date_but_keeps_device_and_machine_approval_distinct() {
    use cortexkit_account_cli::notice::{signin_label, EnrollmentView};

    let bytes = include_bytes!("fixtures/email-device-approval-v1/email-device-approval.json");
    assert_eq!(
        cortexkit_account_cli::machine::hex(&Sha256::digest(bytes)),
        "2e12d14190c309ac72859db8fb83e5f85133cbdfd4ba40dddefc9861d7b49ab2"
    );
    let sample: Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(sample["notice"]["enrollment"], sample["card"]);
    let mut card: EnrollmentView = serde_json::from_value(sample["card"].clone()).unwrap();
    card.validate().unwrap();
    assert_eq!(card.roster, "pair");
    assert_eq!(signin_label(&card.signin_method), "email code");
    let created = card.created_at_ms.parse::<u64>().unwrap();
    let date = card.activate_after_ms.parse::<u64>().unwrap();
    assert_eq!(date - created, 48 * 60 * 60 * 1000);
    let before = cortexkit_account_cli::devices::pending_text(&card, created);
    assert!(before.contains(&card.target().unwrap().code.to_string()));
    assert!(!before.contains("any moment now"));
    assert!(cortexkit_account_cli::devices::pending_text(&card, date).contains("any moment now"));
    card.activate_after_ms = (created + 7 * 24 * 60 * 60 * 1000).to_string();
    let moved = cortexkit_account_cli::devices::pending_text(&card, date);
    assert_ne!(before, moved);
    assert!(!moved.contains("any moment now"));

    // The sample's approver is a Connected Devices entry, not an account machine key.
    let challenge: ActionChallenge = serde_json::from_value(sample["challenge"].clone()).unwrap();
    assert_eq!(challenge.approver_roster, "rendezvous");
    assert_eq!(challenge.enrollment_id, card.enrollment_id);
    assert_eq!(challenge.target_approval_fingerprint, card.fingerprint);
    let signed = &sample["signed_statement"];
    assert_eq!(signed["challenge_id"], challenge.challenge_id);
    UnparsedPublicKey::new(
        &ED25519,
        unhex(text(&sample, "approver_ed25519_pubkey_hex")),
    )
    .verify(
        text(&sample["challenge"], "transcript").as_bytes(),
        &unhex(text(signed, "signature")),
    )
    .unwrap();
    assert_eq!(
        action_transcript(&challenge, "01ARZ3NDEKTSV4RRFFQ69G5FAY"),
        Err(TranscriptError::ContextMismatch("machine actor"))
    );
}

#[test]
fn a_waiting_computer_can_get_a_new_date_without_a_new_request_version() {
    use cortexkit_account_cli::approval::EnrollmentStatus;
    use cortexkit_account_cli::devices::pending_text;
    use cortexkit_account_cli::notice::local_moment;

    let bytes = include_bytes!("fixtures/waiting-join-v1/status.json");
    assert_eq!(
        cortexkit_account_cli::machine::hex(&Sha256::digest(bytes)),
        "7a77bd9ae1b3a63537e23c38729d03ed56e164da647745ef652e727206cb0123"
    );
    let cases: Vec<Value> = serde_json::from_slice(bytes).unwrap();
    assert_eq!(cases.len(), 11);
    let mut changes = vec![];
    let mut states = [0; 3];
    for case in cases {
        let mut previous: Option<EnrollmentStatus> = None;
        for reply in case["replies"].as_array().unwrap() {
            let status: EnrollmentStatus = serde_json::from_str(reply.as_str().unwrap()).unwrap();
            let card = &status.enrollment;
            card.validate().unwrap();
            match card.state.as_str() {
                "pending" => {
                    states[0] += 1;
                    let now = card.created_at_ms.parse().unwrap();
                    let time = card.activate_after_ms.parse().unwrap();
                    let shown = pending_text(card, now);
                    assert!(shown.contains(&local_moment(time)));
                    if let Some(old) = &previous {
                        let prior = &old.enrollment;
                        assert_eq!(card.enrollment_id, prior.enrollment_id);
                        assert_eq!(card.state_version, prior.state_version);
                        let old_time = prior.activate_after_ms.parse().unwrap();
                        assert!(!shown.contains(&local_moment(old_time)));
                        changes.push((card.roster.clone(), time > old_time));
                    }
                }
                "cancelled" => states[1] += 1,
                "active" => {
                    // Approval and collection are separate steps on both routes.
                    assert!(!card.access_ready);
                    states[2] += 1;
                }
                _ => panic!("unexpected enrollment state"),
            }
            previous = Some(status);
        }
    }
    assert_eq!(states, [15, 3, 2]);
    assert_eq!(
        changes,
        [
            ("machine".into(), true),
            ("machine".into(), true),
            ("machine".into(), false),
            ("pair".into(), true)
        ]
    );
}

#[test]
fn the_copied_vectors_match_their_published_checksums() {
    let sums = std::fs::read_to_string(fixture_dir().join("SHA256SUMS")).unwrap();
    let mut checked = 0;
    for line in sums.lines() {
        let (digest, name) = line.split_once("  ").unwrap();
        let bytes = std::fs::read(fixture_dir().join(name)).unwrap();
        assert_eq!(
            cortexkit_account_cli::machine::hex(&Sha256::digest(&bytes)),
            digest,
            "{name}"
        );
        checked += 1;
    }
    assert_eq!(checked, 6);
}

/// The join tests serve these refusals from a stand-in as `{"error": <code>}` with the
/// status below. This ties them to what the real routes answered.
#[test]
fn the_refusals_of_a_join_are_the_ones_the_services_sent() {
    let recorded = fixture("pair-refusals.json");
    let refusals: Vec<_> = recorded["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["reply"]["status"].as_u64().unwrap() >= 400)
        .map(|case| {
            (
                text(&case["request"], "path"),
                case["reply"]["status"].as_u64().unwrap(),
                serde_json::from_str::<Value>(text(&case["reply"], "body")).unwrap(),
            )
        })
        .collect();
    assert_eq!(
        refusals,
        [
            ("/v1/device/pair", 409, json!({"error": "key_retired"})),
            (
                "/v1/device/pair",
                409,
                json!({"error": "enrolled_elsewhere"})
            ),
            (
                "/v1/machine/enroll/start",
                400,
                json!({"error": "label_invalid"})
            ),
            ("/v1/device/pair", 409, json!({"error": "key_limit"})),
            // The same request again, five minutes after its sign-in.
            (
                "/v1/device/pair",
                403,
                json!({"error": "signin_context_required"})
            ),
        ]
    );
}

#[test]
fn the_pair_fingerprint_and_code_match_the_server() {
    let cases = fixture("pair-fingerprint.json");
    let cases = cases["cases"].as_array().unwrap();
    let ok = cases.iter().find(|c| c["ok"] == true).unwrap();
    let computed = PairApprovalFingerprint::from_public_keys_hex(
        text(ok, "machine_ed25519_hex"),
        text(ok, "x25519_hex"),
        text(ok, "ed25519_hex"),
    )
    .unwrap();
    assert_eq!(computed.to_hex(), text(ok, "fingerprint_hex"));
    let presented = TargetPresentation::for_pair(
        text(ok, "x25519_hex"),
        &PairMachine {
            key_id: "01ARZ3NDEKTSV4RRFFQ69G5FAY".into(),
            ed25519_pubkey_hex: text(ok, "machine_ed25519_hex").into(),
        },
        text(ok, "x25519_hex"),
        text(ok, "ed25519_hex"),
        text(ok, "fingerprint_hex"),
    )
    .unwrap();
    assert_eq!(presented.code.to_string(), text(ok, "code"));

    let refusals: Vec<_> = cases.iter().filter(|c| c["ok"] == false).collect();
    assert_eq!(refusals.len(), 3);
    for case in refusals {
        let refused = TargetPresentation::for_pair(
            text(case, "device_id"),
            &PairMachine {
                key_id: "01ARZ3NDEKTSV4RRFFQ69G5FAY".into(),
                ed25519_pubkey_hex: text(case, "machine_ed25519_hex").into(),
            },
            text(case, "x25519_hex"),
            text(case, "ed25519_hex"),
            text(ok, "fingerprint_hex"),
        );
        assert!(refused.is_err(), "{}", text(case, "name"));
    }
}

// The server's A fields, as the approve/cancel challenge reply carries them.
fn challenge(vectors: &Value, fields: &Value, action: &str) -> ActionChallenge {
    let target = &vectors["target"];
    let dash = |key: &str| text(fields, key) == "-";
    let predecessor = if dash("predecessor_device_id_or_dash") {
        Value::Null
    } else {
        json!({
            "device_id": fields["predecessor_device_id_or_dash"],
            "approval_generation": fields["predecessor_approval_generation_or_dash"],
            "approval_fingerprint": fields["predecessor_approval_fingerprint_or_dash"],
        })
    };
    serde_json::from_value(json!({
        "challenge_id": fields["challenge_id"], "nonce": fields["nonce"],
        "expires_at_ms": fields["expires_at_ms"], "account": fields["account"],
        "lifecycle_generation": fields["lifecycle_generation"],
        "enrollment_id": fields["enrollment_id"],
        "enrollment_version": fields["enrollment_version"], "action": action,
        "target_roster": fields["target_roster"], "target_device_id": fields["target_device_id"],
        "target_approval_fingerprint": fields["target_approval_fingerprint"],
        "ed25519_pubkey_hex": target["ed25519_hex"], "x25519_pubkey_hex": target["x25519_hex"],
        "machine": {"key_id": "01ARZ3NDEKTSV4RRFFQ69G5FAY", "ed25519_pubkey_hex": target["machine_ed25519_hex"]},
        "approver_roster": fields["approver_roster"],
        "approver_device_id": fields["approver_device_id"],
        "approver_generation": fields["approver_generation"],
        "actor_key_id": fields["actor_key_id"], "predecessor": predecessor, "transcript": ""
    }))
    .unwrap()
}

#[test]
fn a_computer_approves_and_cancels_a_pair_with_the_servers_exact_bytes() {
    let vectors = fixture("pair-actions.json");
    let mut checked = 0;
    for case in vectors["cases"].as_array().unwrap() {
        let action = match text(case, "tag") {
            "cortexkit-machine-approve|v1" => "approve",
            "cortexkit-machine-cancel|v1" => "cancel",
            // Phone and Connected Devices actors sign their own families.
            _ => continue,
        };
        let c = challenge(&vectors, &case["fields"], action);
        let signer = text(&case["actor"]["device"], "device_id");
        let bytes = action_transcript(&c, signer).unwrap();
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            text(case, "transcript")
        );
        UnparsedPublicKey::new(
            &ED25519,
            unhex(text(&case["actor"]["device"], "ed25519_hex")),
        )
        .verify(&bytes, &unhex(text(case, "signature_hex")))
        .unwrap();
        checked += 1;
    }
    assert_eq!(checked, 2);

    let refusal = &vectors["refusals"][0];
    assert_eq!(text(refusal, "name"), "pair target with a predecessor");
    let mut fields = refusal["fields"].clone();
    // The server's refusal row uses a Connected Devices approver; the predecessor
    // rule is the same for a computer, so check it through the computer's builder.
    fields["approver_roster"] = json!("machine");
    fields["approver_device_id"] = json!("01ARZ3NDEKTSV4RRFFQ69G5FAY");
    let c = challenge(&vectors, &fields, "approve");
    assert_eq!(
        action_transcript(&c, "01ARZ3NDEKTSV4RRFFQ69G5FAY"),
        Err(TranscriptError::ContextMismatch("predecessor"))
    );
}

fn pair_keys(device: &Value) -> PairKeys {
    PairKeys {
        machine_ed25519_hex: text(device, "machine_ed25519_hex").into(),
        x25519_hex: text(device, "x25519_hex").into(),
        ed25519_hex: text(device, "ed25519_hex").into(),
    }
}

fn pair_challenge(fields: &Value) -> PairChallenge {
    PairChallenge {
        challenge_id: text(fields, "challenge_id").into(),
        account: text(fields, "account").into(),
        flow_id: text(fields, "flow_id").into(),
        nonce: text(fields, "nonce").into(),
        server_eph_x25519_pubkey: text(fields, "server_eph_x25519_hex").into(),
        expires_at_ms: text(fields, "expires_at_ms").into(),
        pair_approval_fingerprint: text(fields, "pair_approval_fingerprint").into(),
        metadata_sha256: text(fields, "metadata_sha256").into(),
        transcript_body: String::new(),
    }
}

#[test]
fn the_vault_key_proves_a_pair_request_with_the_servers_exact_bytes() {
    let vectors = fixture("pair-proofs.json");
    let m = &vectors["metadata"];
    let metadata = PairMetadata {
        capabilities: Some(
            m["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap().to_owned())
                .collect(),
        ),
        name: text(m, "name").into(),
        platform: text(m, "platform").into(),
        push_seal_pubkey_hex: Some(text(m, "push_seal_pubkey_hex").into()),
    };
    // The non-ASCII name stays literal UTF-8, as RFC 8785 requires.
    assert_eq!(metadata.canonical_json(), text(&vectors, "metadata_json"));
    assert_eq!(
        metadata.sha256_hex(),
        text(&vectors["fields"], "metadata_sha256")
    );

    let keys = pair_keys(&vectors["device"]);
    let c = pair_challenge(&vectors["fields"]);
    let bytes = pair_machine_transcript(&c, &keys, &metadata).unwrap();
    assert_eq!(
        String::from_utf8(bytes.clone()).unwrap(),
        text(&vectors["transcripts"], "ck-pair-machine-v1")
    );
    let machine_key = UnparsedPublicKey::new(&ED25519, unhex(&keys.machine_ed25519_hex));
    machine_key
        .verify(&bytes, &unhex(text(&vectors["proofs"], "machine_sig_hex")))
        .unwrap();

    let refusals = vectors["refusals"].as_array().unwrap();
    let swapped = refusals
        .iter()
        .find(|r| text(r, "name") == "machine proof replaced by the device Ed25519 proof")
        .unwrap();
    assert!(machine_key
        .verify(&bytes, &unhex(text(&swapped["proofs"], "machine_sig_hex")))
        .is_err());
    let other_name = refusals
        .iter()
        .find(|r| text(r, "name") == "metadata hash of a different name")
        .unwrap();
    assert_eq!(
        pair_machine_transcript(&pair_challenge(&other_name["fields"]), &keys, &metadata),
        Err(TranscriptError::ContextMismatch("metadata_sha256"))
    );
    let mut other_keys = keys.clone();
    other_keys.machine_ed25519_hex = text(&vectors["device"], "ed25519_hex").into();
    assert!(pair_machine_transcript(&c, &other_keys, &metadata).is_err());
}

#[test]
fn the_vault_key_collects_refreshes_and_withdraws_its_half_with_the_servers_exact_bytes() {
    let vectors = fixture("pair-possession.json");
    let target = &vectors["target"];
    let fields = &vectors["fields"];
    let mut checked = 0;
    for case in vectors["cases"].as_array().unwrap() {
        let purpose = match text(case, "tag") {
            "cortexkit-machine-collect|v1" => "collect",
            "cortexkit-machine-refresh|v1" => "refresh",
            "cortexkit-machine-withdraw|v1" => "withdraw",
            // Connected Devices proves its own half.
            _ => continue,
        };
        let c: PossessionChallenge = serde_json::from_value(json!({
            "purpose": purpose, "challenge_id": fields["challenge_id"], "nonce": fields["nonce"],
            "expires_at_ms": fields["expires_at_ms"], "account": fields["account"],
            "lifecycle_generation": fields["lifecycle_generation"],
            "enrollment_id": fields["enrollment_id"], "enrollment_version": fields["enrollment_version"],
            "target_approval_generation": fields["target_approval_generation"],
            "owner_generation": fields["owner_generation"], "target_roster": "pair",
            "target_device_id": target["device_id"],
            "target_approval_fingerprint": fields["target_approval_fingerprint"],
            "ed25519_pubkey_hex": target["ed25519_hex"], "x25519_pubkey_hex": target["x25519_hex"],
            "machine": {"key_id": "01ARZ3NDEKTSV4RRFFQ69G5FAY", "ed25519_pubkey_hex": target["machine_ed25519_hex"]},
            "transcript": ""
        }))
        .unwrap();
        let bytes = possession_transcript(&c, text(target, "machine_ed25519_hex")).unwrap();
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            text(case, "transcript")
        );
        UnparsedPublicKey::new(&ED25519, unhex(text(target, "machine_ed25519_hex")))
            .verify(&bytes, &unhex(text(case, "signature_hex")))
            .unwrap();
        checked += 1;
    }
    assert_eq!(checked, 3);
}
