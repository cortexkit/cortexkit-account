//! Signing transcripts for device-approval operations on this computer.
//!
//! Builders reconstruct bytes from the challenge, never from its untrusted `transcript`
//! member. They validate syntax, target fingerprints and the local signer's identity;
//! eligibility, expiry and challenge spending remain the server's responsibility.
//! No signing key is accepted or retained here.

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::device_scalar::{
    validate_decimal, validate_ed25519, validate_hex32, validate_nonce, validate_roster,
    validate_ulid, Grammar as ScalarGrammar, ScalarError,
};
use crate::machine::hex;

const AUDIENCE: &str = "account.cortexkit.io";

// New challenge decimals are JSON strings, unlike legacy machine timestamps.
// Keep their wire type here; canonical syntax and range are checked by the builders.
mod decimal_wire {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &str, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        String::deserialize(d)
    }
}

fn scalar(error: ScalarError) -> TranscriptError {
    match error {
        ScalarError::InvalidField { field, grammar } => {
            TranscriptError::InvalidField { field, grammar }
        }
    }
}

/// The scalar grammar refuses with its own error; builders and decoders share one
/// failure type so a caller can name the refused field either way.
impl From<ScalarError> for TranscriptError {
    fn from(error: ScalarError) -> Self {
        match error {
            ScalarError::InvalidField { field, grammar } => Self::InvalidField { field, grammar },
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TranscriptError {
    #[error("invalid {field}: expected {grammar:?}")]
    InvalidField {
        field: &'static str,
        grammar: ScalarGrammar,
    },
    #[error("challenge context mismatch: {0}")]
    ContextMismatch(&'static str),
    #[error("target approval fingerprint does not match the public keys")]
    FingerprintMismatch,
    #[error("X25519 target key is in the low-order blocklist")]
    LowOrderX25519TargetKey,
}

type Result<T> = std::result::Result<T, TranscriptError>;

/// Unlike the machine key fingerprint, this hashes a domain-separated UTF-8 preimage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineApprovalFingerprint([u8; 32]);

impl MachineApprovalFingerprint {
    pub fn from_ed25519_hex(ed25519_pubkey_hex: &str) -> Result<Self> {
        ed25519_key(ed25519_pubkey_hex)?;
        Ok(Self(
            Sha256::digest(format!(
                "ck-device-fingerprint-v1|machine|{ed25519_pubkey_hex}"
            ))
            .into(),
        ))
    }

    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }

    pub fn comparison_code(&self) -> ApprovalComparisonCode {
        let first_eight = u64::from_be_bytes(self.0[..8].try_into().expect("eight digest bytes"));
        ApprovalComparisonCode(format!("{:012}", first_eight % 1_000_000_000_000))
    }
}

/// Approval fingerprint for a rendezvous target approved by a machine actor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RendezvousApprovalFingerprint([u8; 32]);

/// Approval fingerprint for a new computer joining both rosters in one request: its
/// vault machine key first, then its Connected Devices X25519 and Ed25519 keys. One
/// code over all three keys means nobody approves a key whose fingerprint they did not
/// check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairApprovalFingerprint([u8; 32]);

impl PairApprovalFingerprint {
    pub fn from_public_keys_hex(
        machine_ed25519_hex: &str,
        x25519_hex: &str,
        ed25519_hex: &str,
    ) -> Result<Self> {
        ed25519_key(machine_ed25519_hex)?;
        x25519_key(x25519_hex)?;
        ed25519_key(ed25519_hex)?;
        // The two Ed25519 keys sign different statements; one key in both roles would
        // let a proof made for one half stand for the other.
        if machine_ed25519_hex == ed25519_hex {
            return Err(TranscriptError::ContextMismatch(
                "machine.ed25519_pubkey_hex",
            ));
        }
        Ok(Self(
            Sha256::digest(format!(
                "ck-device-fingerprint-v1|pair|{machine_ed25519_hex}|{x25519_hex}|{ed25519_hex}"
            ))
            .into(),
        ))
    }

    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }
}

/// The vault machine key a pair carries beside its Connected Devices keys. Views,
/// notices and approve/cancel challenges carry it only when the roster is `pair`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairMachine {
    pub key_id: String,
    pub ed25519_pubkey_hex: String,
}

impl RendezvousApprovalFingerprint {
    pub fn from_public_keys_hex(x25519_hex: &str, ed25519_hex: &str) -> Result<Self> {
        x25519_key(x25519_hex)?;
        ed25519_key(ed25519_hex)?;
        Ok(Self(
            Sha256::digest(format!(
                "ck-device-fingerprint-v1|rendezvous|{x25519_hex}|{ed25519_hex}"
            ))
            .into(),
        ))
    }

    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalComparisonCode(String);

impl ApprovalComparisonCode {
    pub fn digits(&self) -> &str {
        &self.0
    }

    /// The code for an already computed 64-hex approval fingerprint, using section 14's
    /// F rule: the first eight digest bytes as a big-endian integer, modulo 10^12.
    pub fn from_fingerprint(fingerprint_hex: &str) -> Self {
        assert!(
            fingerprint_hex.len() >= 16,
            "an approval fingerprint has eight digest bytes"
        );
        let first_eight = u64::from_str_radix(&fingerprint_hex[..16], 16).expect("lowercase hex");
        Self(format!("{:012}", first_eight % 1_000_000_000_000))
    }
}

impl std::fmt::Display for ApprovalComparisonCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}-{}", &self.0[..4], &self.0[4..8], &self.0[8..])
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Predecessor {
    pub device_id: String,
    #[serde(with = "decimal_wire")]
    pub approval_generation: String,
    pub approval_fingerprint: String,
}

// An absent X25519 member is different from a present null member in the wire grammar.
fn present_key<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

// Like the X25519 member: a pair's machine key is either present or absent, never null.
fn present_machine<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<PairMachine>, D::Error> {
    PairMachine::deserialize(d).map(Some)
}

fn required_predecessor<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Predecessor>, D::Error> {
    Option::deserialize(d)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionChallenge {
    pub challenge_id: String,
    pub nonce: String,
    #[serde(with = "decimal_wire")]
    pub expires_at_ms: String,
    pub account: String,
    #[serde(with = "decimal_wire")]
    pub lifecycle_generation: String,
    pub enrollment_id: String,
    #[serde(with = "decimal_wire")]
    pub enrollment_version: String,
    pub action: String,
    pub target_roster: String,
    pub target_device_id: String,
    pub target_approval_fingerprint: String,
    pub ed25519_pubkey_hex: String,
    #[serde(
        default,
        deserialize_with = "present_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub x25519_pubkey_hex: Option<String>,
    #[serde(
        default,
        deserialize_with = "present_machine",
        skip_serializing_if = "Option::is_none"
    )]
    pub machine: Option<PairMachine>,
    pub approver_roster: String,
    pub approver_device_id: String,
    #[serde(with = "decimal_wire")]
    pub approver_generation: String,
    pub actor_key_id: String,
    #[serde(deserialize_with = "required_predecessor")]
    pub predecessor: Option<Predecessor>,
    pub transcript: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PossessionChallenge {
    pub purpose: String,
    pub challenge_id: String,
    pub nonce: String,
    #[serde(with = "decimal_wire")]
    pub expires_at_ms: String,
    pub account: String,
    #[serde(with = "decimal_wire")]
    pub lifecycle_generation: String,
    pub enrollment_id: String,
    #[serde(with = "decimal_wire")]
    pub enrollment_version: String,
    #[serde(with = "decimal_wire")]
    pub target_approval_generation: String,
    #[serde(with = "decimal_wire")]
    pub owner_generation: String,
    pub target_roster: String,
    pub target_device_id: String,
    pub target_approval_fingerprint: String,
    pub ed25519_pubkey_hex: String,
    #[serde(
        default,
        deserialize_with = "present_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub x25519_pubkey_hex: Option<String>,
    /// A pair's vault key: the half this computer proves, beside the Connected Devices
    /// keys that rebuild the pair fingerprint.
    #[serde(
        default,
        deserialize_with = "present_machine",
        skip_serializing_if = "Option::is_none"
    )]
    pub machine: Option<PairMachine>,
    pub transcript: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalChallenge {
    pub challenge_id: String,
    pub nonce: String,
    #[serde(with = "decimal_wire")]
    pub expires_at_ms: String,
    pub account: String,
    #[serde(with = "decimal_wire")]
    pub lifecycle_generation: String,
    pub removal_id: String,
    #[serde(with = "decimal_wire")]
    pub removal_version: String,
    pub action: String,
    pub kind: String,
    pub target_roster: String,
    pub target_device_id: String,
    #[serde(with = "decimal_wire")]
    pub target_approval_generation: String,
    pub target_approval_fingerprint: String,
    pub ed25519_pubkey_hex: String,
    #[serde(
        default,
        deserialize_with = "present_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub x25519_pubkey_hex: Option<String>,
    pub actor_roster: String,
    pub actor_device_id: String,
    #[serde(with = "decimal_wire")]
    pub actor_approval_generation: String,
    pub actor_key_id: String,
    pub transcript: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MergeChallenge {
    pub challenge_id: String,
    pub nonce: String,
    #[serde(with = "decimal_wire")]
    pub expires_at_ms: String,
    pub merge_id: String,
    #[serde(with = "decimal_wire")]
    pub merge_version: String,
    pub primary_account: String,
    #[serde(with = "decimal_wire")]
    pub primary_lifecycle_generation: String,
    pub secondary_account: String,
    #[serde(with = "decimal_wire")]
    pub secondary_lifecycle_generation: String,
    pub actor_account: String,
    pub actor_roster: String,
    pub actor_device_id: String,
    #[serde(with = "decimal_wire")]
    pub actor_approval_generation: String,
    pub actor_key_id: String,
    pub transcript: String,
}

/// Builds a machine approve/cancel transcript.
/// `signer_key_id` is the local vault machine key's registered ULID.
pub fn action_transcript(c: &ActionChallenge, signer_key_id: &str) -> Result<Vec<u8>> {
    let tag = match c.action.as_str() {
        "approve" => "cortexkit-machine-approve|v1",
        "cancel" => "cortexkit-machine-cancel|v1",
        _ => return invalid("action", ScalarGrammar::Action),
    };
    common(&c.challenge_id, &c.nonce, &c.expires_at_ms)?;
    ulid("account", &c.account)?;
    decimal("lifecycle_generation", &c.lifecycle_generation, false)?;
    ulid("enrollment_id", &c.enrollment_id)?;
    decimal("enrollment_version", &c.enrollment_version, true)?;
    target(
        &c.target_roster,
        &c.target_device_id,
        &c.target_approval_fingerprint,
        &c.ed25519_pubkey_hex,
        c.x25519_pubkey_hex.as_deref(),
        c.machine.as_ref(),
    )?;
    // A pair only adds a computer; it never replaces one.
    if c.target_roster == "pair" && c.predecessor.is_some() {
        return Err(TranscriptError::ContextMismatch("predecessor"));
    }
    machine_actor(
        &c.approver_roster,
        &c.approver_device_id,
        &c.approver_generation,
        &c.actor_key_id,
        signer_key_id,
    )?;
    let predecessor = if let Some(p) = &c.predecessor {
        device_id("predecessor.device_id", &c.target_roster, &p.device_id)?;
        decimal(
            "predecessor.approval_generation",
            &p.approval_generation,
            true,
        )?;
        hex32("predecessor.approval_fingerprint", &p.approval_fingerprint)?;
        [
            p.device_id.as_str(),
            p.approval_generation.as_str(),
            p.approval_fingerprint.as_str(),
        ]
    } else {
        ["-", "-", "-"]
    };
    Ok(join(&[
        tag,
        AUDIENCE,
        &c.account,
        &c.lifecycle_generation,
        &c.target_roster,
        &c.enrollment_id,
        &c.enrollment_version,
        &c.target_device_id,
        &c.target_approval_fingerprint,
        predecessor[0],
        predecessor[1],
        predecessor[2],
        &c.approver_roster,
        &c.approver_device_id,
        &c.approver_generation,
        &c.actor_key_id,
        &c.challenge_id,
        &c.nonce,
        &c.expires_at_ms,
    ]))
}

impl PossessionChallenge {
    /// The vault key this computer proves possession of: a machine target's own key, or
    /// a pair's `machine` half. Any other shape names no key of this computer's.
    pub fn target_ed25519_hex(&self) -> Option<&str> {
        match (
            self.target_roster.as_str(),
            &self.x25519_pubkey_hex,
            &self.machine,
        ) {
            ("machine", None, None) => Some(self.ed25519_pubkey_hex.as_str()),
            ("pair", Some(_), Some(machine)) => Some(machine.ed25519_pubkey_hex.as_str()),
            _ => None,
        }
    }
}

/// The challenge a pair registration signs (`POST /v1/device/pair/challenge`).
/// `transcript_body` is a server debugging aid; the builder rebuilds the line itself.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairChallenge {
    pub challenge_id: String,
    pub account: String,
    pub flow_id: String,
    pub nonce: String,
    pub server_eph_x25519_pubkey: String,
    #[serde(with = "decimal_wire")]
    pub expires_at_ms: String,
    pub pair_approval_fingerprint: String,
    pub metadata_sha256: String,
    pub transcript_body: String,
}

/// The three public keys a new computer adds in one pair request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairKeys {
    pub machine_ed25519_hex: String,
    pub x25519_hex: String,
    pub ed25519_hex: String,
}

/// The descriptive fields a pair request binds by hash rather than placing free text in
/// the pipe-delimited line. Members are declared in sorted key order and optional ones
/// are omitted, so serde's compact JSON is the RFC 8785 canonical form for these
/// string-only values.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct PairMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<String>>,
    pub name: String,
    pub platform: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub push_seal_pubkey_hex: Option<String>,
}

impl PairMetadata {
    pub fn canonical_json(&self) -> String {
        serde_json::to_string(self).expect("string-only metadata serializes")
    }

    pub fn sha256_hex(&self) -> String {
        hex(&Sha256::digest(self.canonical_json().as_bytes()))
    }
}

/// Builds the line the vault's machine key signs to prove it belongs to this pair
/// request. It refuses a challenge whose fingerprint or metadata hash differs from what
/// this computer sent, so the key never signs for keys or a name it did not submit.
pub fn pair_machine_transcript(
    c: &PairChallenge,
    keys: &PairKeys,
    metadata: &PairMetadata,
) -> Result<Vec<u8>> {
    common(&c.challenge_id, &c.nonce, &c.expires_at_ms)?;
    ulid("account", &c.account)?;
    ulid("flow_id", &c.flow_id)?;
    x25519_key(&c.server_eph_x25519_pubkey)?;
    hex32("pair_approval_fingerprint", &c.pair_approval_fingerprint)?;
    hex32("metadata_sha256", &c.metadata_sha256)?;
    let fingerprint = PairApprovalFingerprint::from_public_keys_hex(
        &keys.machine_ed25519_hex,
        &keys.x25519_hex,
        &keys.ed25519_hex,
    )?
    .to_hex();
    if fingerprint != c.pair_approval_fingerprint {
        return Err(TranscriptError::FingerprintMismatch);
    }
    if metadata.sha256_hex() != c.metadata_sha256 {
        return Err(TranscriptError::ContextMismatch("metadata_sha256"));
    }
    Ok(join(&[
        "ck-pair-machine-v1",
        AUDIENCE,
        &c.account,
        &c.flow_id,
        &c.challenge_id,
        &c.nonce,
        &c.expires_at_ms,
        &c.server_eph_x25519_pubkey,
        &c.pair_approval_fingerprint,
        &keys.machine_ed25519_hex,
        &keys.x25519_hex,
        &keys.ed25519_hex,
        &c.metadata_sha256,
    ]))
}

/// Builds a collect/refresh/withdraw transcript for the pending machine's key.
/// `signer_ed25519_hex` must match the challenge's target Ed25519 public key.
pub fn possession_transcript(c: &PossessionChallenge, signer_ed25519_hex: &str) -> Result<Vec<u8>> {
    let tag = match c.purpose.as_str() {
        "collect" => "cortexkit-machine-collect|v1",
        "refresh" => "cortexkit-machine-refresh|v1",
        "withdraw" => "cortexkit-machine-withdraw|v1",
        _ => return invalid("purpose", ScalarGrammar::Purpose),
    };
    common(&c.challenge_id, &c.nonce, &c.expires_at_ms)?;
    ulid("account", &c.account)?;
    decimal("lifecycle_generation", &c.lifecycle_generation, false)?;
    ulid("enrollment_id", &c.enrollment_id)?;
    decimal("enrollment_version", &c.enrollment_version, true)?;
    decimal(
        "target_approval_generation",
        &c.target_approval_generation,
        true,
    )?;
    decimal("owner_generation", &c.owner_generation, true)?;
    target(
        &c.target_roster,
        &c.target_device_id,
        &c.target_approval_fingerprint,
        &c.ed25519_pubkey_hex,
        c.x25519_pubkey_hex.as_deref(),
        c.machine.as_ref(),
    )?;
    ed25519_key(signer_ed25519_hex)?;
    // This computer proves only its vault key: a machine target's own key, or a pair's
    // `machine` half. Connected Devices proves the pair's other keys itself.
    let own_key = match (c.target_roster.as_str(), &c.machine) {
        ("machine", None) => c.ed25519_pubkey_hex.as_str(),
        ("pair", Some(machine)) => machine.ed25519_pubkey_hex.as_str(),
        _ => return Err(TranscriptError::ContextMismatch("possession signer")),
    };
    if own_key != signer_ed25519_hex {
        return Err(TranscriptError::ContextMismatch("possession signer"));
    }
    Ok(join(&[
        tag,
        AUDIENCE,
        &c.account,
        &c.lifecycle_generation,
        &c.enrollment_id,
        &c.enrollment_version,
        &c.target_approval_generation,
        &c.owner_generation,
        &c.target_approval_fingerprint,
        &c.challenge_id,
        &c.nonce,
        &c.expires_at_ms,
    ]))
}

/// Builds a removal authorize/cancel transcript. A machine actor may revoke a
/// machine or rendezvous device, or rotate a rendezvous token.
pub fn removal_transcript(c: &RemovalChallenge, signer_key_id: &str) -> Result<Vec<u8>> {
    let tag = match c.action.as_str() {
        "authorize" => "cortexkit-machine-removal-authorize|v1",
        "cancel" => "cortexkit-machine-removal-cancel|v1",
        _ => return invalid("action", ScalarGrammar::Action),
    };
    common(&c.challenge_id, &c.nonce, &c.expires_at_ms)?;
    ulid("account", &c.account)?;
    decimal("lifecycle_generation", &c.lifecycle_generation, false)?;
    ulid("removal_id", &c.removal_id)?;
    decimal("removal_version", &c.removal_version, true)?;
    target(
        &c.target_roster,
        &c.target_device_id,
        &c.target_approval_fingerprint,
        &c.ed25519_pubkey_hex,
        c.x25519_pubkey_hex.as_deref(),
        None,
    )?;
    match c.kind.as_str() {
        "revoke" => (),
        "rotate-token" if c.target_roster == "rendezvous" => (),
        _ => return invalid("kind", ScalarGrammar::RemovalKind),
    }
    decimal(
        "target_approval_generation",
        &c.target_approval_generation,
        true,
    )?;
    machine_actor(
        &c.actor_roster,
        &c.actor_device_id,
        &c.actor_approval_generation,
        &c.actor_key_id,
        signer_key_id,
    )?;
    Ok(join(&[
        tag,
        AUDIENCE,
        &c.account,
        &c.lifecycle_generation,
        &c.removal_id,
        &c.removal_version,
        &c.kind,
        &c.target_roster,
        &c.target_device_id,
        &c.target_approval_generation,
        &c.target_approval_fingerprint,
        &c.actor_roster,
        &c.actor_device_id,
        &c.actor_approval_generation,
        &c.actor_key_id,
        &c.challenge_id,
        &c.nonce,
        &c.expires_at_ms,
    ]))
}

/// Builds the machine merge-cancel transcript, retaining primary/secondary order.
pub fn merge_transcript(c: &MergeChallenge, signer_key_id: &str) -> Result<Vec<u8>> {
    common(&c.challenge_id, &c.nonce, &c.expires_at_ms)?;
    ulid("merge_id", &c.merge_id)?;
    decimal("merge_version", &c.merge_version, true)?;
    ulid("primary_account", &c.primary_account)?;
    decimal(
        "primary_lifecycle_generation",
        &c.primary_lifecycle_generation,
        false,
    )?;
    ulid("secondary_account", &c.secondary_account)?;
    decimal(
        "secondary_lifecycle_generation",
        &c.secondary_lifecycle_generation,
        false,
    )?;
    ulid("actor_account", &c.actor_account)?;
    if c.actor_account != c.primary_account && c.actor_account != c.secondary_account {
        return Err(TranscriptError::ContextMismatch("actor_account"));
    }
    machine_actor(
        &c.actor_roster,
        &c.actor_device_id,
        &c.actor_approval_generation,
        &c.actor_key_id,
        signer_key_id,
    )?;
    Ok(join(&[
        "cortexkit-machine-merge-cancel|v1",
        AUDIENCE,
        &c.merge_id,
        &c.merge_version,
        &c.primary_account,
        &c.primary_lifecycle_generation,
        &c.secondary_account,
        &c.secondary_lifecycle_generation,
        &c.actor_account,
        &c.actor_roster,
        &c.actor_device_id,
        &c.actor_approval_generation,
        &c.actor_key_id,
        &c.challenge_id,
        &c.nonce,
        &c.expires_at_ms,
    ]))
}

fn join(fields: &[&str]) -> Vec<u8> {
    fields.join("|").into_bytes()
}

fn invalid<T>(field: &'static str, grammar: ScalarGrammar) -> Result<T> {
    Err(TranscriptError::InvalidField { field, grammar })
}

// Thin wrappers so every builder below keeps naming the field it refused, while the
// grammar itself lives once in `device_scalar`.
fn ulid(field: &'static str, s: &str) -> Result<()> {
    validate_ulid(field, s).map_err(scalar)
}

fn hex32(field: &'static str, s: &str) -> Result<()> {
    validate_hex32(field, s).map_err(scalar)
}

fn decimal(field: &'static str, s: &str, positive: bool) -> Result<()> {
    validate_decimal(field, s, positive).map_err(scalar)
}

fn common(challenge_id: &str, nonce: &str, expires_at_ms: &str) -> Result<()> {
    ulid("challenge_id", challenge_id)?;
    decimal("expires_at_ms", expires_at_ms, false)?;
    validate_nonce("nonce", nonce).map_err(scalar)
}

fn device_id(field: &'static str, roster: &str, id: &str) -> Result<()> {
    validate_roster("roster", roster).map_err(scalar)?;
    match field {
        "target_device_id" => crate::device_scalar::validate_device_id(roster, id).map_err(scalar),
        _ => match roster {
            "machine" => ulid(field, id),
            _ => hex32(field, id),
        },
    }
}

fn machine_actor(
    roster: &str,
    id: &str,
    generation: &str,
    actor_key_id: &str,
    signer: &str,
) -> Result<()> {
    device_id("actor_device_id", roster, id)?;
    decimal("actor_approval_generation", generation, true)?;
    ulid("signer_key_id", signer)?;
    if actor_key_id != "-" {
        return Err(TranscriptError::InvalidField {
            field: "actor_key_id",
            grammar: ScalarGrammar::ComputerActorKeyId,
        });
    }
    if roster != "machine" || id != signer {
        return Err(TranscriptError::ContextMismatch("machine actor"));
    }
    Ok(())
}

fn ed25519_key(s: &str) -> Result<()> {
    validate_ed25519("ed25519_pubkey_hex", s).map_err(scalar)
}

// Copied from libsodium has_small_order, not derived from a point-order test:
// https://github.com/jedisct1/libsodium/blob/1.0.22-RELEASE/src/libsodium/crypto_scalarmult/curve25519/ref10/x25519_ref10.c#L20-L69
const X25519_SMALL_ORDER_HEX: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

fn x25519_key(s: &str) -> Result<()> {
    hex32("x25519_pubkey_hex", s)?;
    let mut bytes: [u8; 32] = std::array::from_fn(|i| {
        u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("validated hex")
    });
    // The design's r3.2 §14, "Key checks in transcripts" (lines 1654-1662),
    // requires precisely this blocklist after masking bit 255, with no wider DH test.
    bytes[31] &= 0x7f;
    if X25519_SMALL_ORDER_HEX.contains(&hex(&bytes).as_str()) {
        return Err(TranscriptError::LowOrderX25519TargetKey);
    }
    Ok(())
}

/// Checks a target's id and fingerprint against the keys the challenge itself carries.
/// `machine` is a pair's vault key: required for `pair` and refused for every other
/// roster. Only approve/cancel challenges can name a pair; possession and removal
/// builders pass `None`, so a pair target refuses there.
fn target(
    roster: &str,
    id: &str,
    fingerprint: &str,
    ed25519: &str,
    x25519: Option<&str>,
    machine: Option<&PairMachine>,
) -> Result<()> {
    if roster == "pair" {
        hex32("target_device_id", id)?;
    } else {
        device_id("target_device_id", roster, id)?;
    }
    hex32("target_approval_fingerprint", fingerprint)?;
    ed25519_key(ed25519)?;
    let expected = match (roster, x25519, machine) {
        ("machine", None, None) => MachineApprovalFingerprint::from_ed25519_hex(ed25519)?.to_hex(),
        ("rendezvous", Some(x), None) => {
            hex32("x25519_pubkey_hex", x)?;
            if id != x {
                return Err(TranscriptError::ContextMismatch("target_device_id"));
            }
            RendezvousApprovalFingerprint::from_public_keys_hex(x, ed25519)?.to_hex()
        }
        ("pair", Some(x), Some(m)) => {
            ulid("machine.key_id", &m.key_id)?;
            if id != x {
                return Err(TranscriptError::ContextMismatch("target_device_id"));
            }
            PairApprovalFingerprint::from_public_keys_hex(&m.ed25519_pubkey_hex, x, ed25519)?
                .to_hex()
        }
        (_, _, Some(_)) => return Err(TranscriptError::ContextMismatch("machine")),
        _ => return Err(TranscriptError::ContextMismatch("x25519_pubkey_hex")),
    };
    if fingerprint == expected {
        Ok(())
    } else {
        Err(TranscriptError::FingerprintMismatch)
    }
}
