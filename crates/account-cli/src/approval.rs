//! Client calls for the account service's device-approval routes.
//!
//! Every call here goes through `AccountClient`. The caller decides what to say
//! about a refusal; this module verifies decisions before returning success.
//! Signing is always the local machine key in the vault, reached through the
//! `MachineSigner` trait; nothing in this module holds a private key.

use reqwest::{Method, StatusCode};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{
    client::{
        AccountClient, ClientError, Pause, RawReply, RemovalEntry, RemovalRequestError,
        RemovalScope, ReplyHeader, ReplyMetadata,
    },
    deletion::TerminalRefusal,
    device_scalar::{decimal_value, small_integer, validate_hex32, validate_ulid, RETRY_SECONDS},
    device_transcript::{
        action_transcript, merge_transcript, possession_transcript, removal_transcript,
        ActionChallenge, MergeChallenge, PossessionChallenge, RemovalChallenge, TranscriptError,
    },
    flow::LoginMethod,
    machine::{self, Error, Handoff, Machine, RemovalCompletionError, RemovalHandoffError, Start},
    machine_signer::MachineSigner,
    notice::{EnrollmentView, MachineNotice, MergeView, RemovalView},
};

/// The seven-day lifetime of an enrollment token (section 5).
pub const ENROLLMENT_TOKEN_LIFETIME_MS: u64 = 7 * 24 * 60 * 60 * 1000;

#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error(transparent)]
    Client(#[from] crate::client::ClientError),
    #[error("the account service returned a malformed or mismatched device-approval reply; the requested outcome is unconfirmed")]
    Invalid,
    #[error("Approval is recorded but activation is still in progress; try again in {0} seconds.")]
    ActivationPending(u64),
    #[error(transparent)]
    Transcript(#[from] TranscriptError),
    #[error(transparent)]
    Machine(#[from] Error),
}

type Result<T> = std::result::Result<T, ApprovalError>;

/// Decodes one of `error`'s documented next steps, or `None` for a code that needs no
/// special sentence. Codes are section 5's refusal table.
pub fn refusal_next_step(code: &str) -> Option<&'static str> {
    Some(match code {
        "device_pending" => {
            "This computer is still waiting for approval, so it cannot use account services yet."
        }
        "enrollment_cancelled" => {
            "This request was cancelled, and cancellation is final. The account accepts a new one from the same computer only 24 hours after the cancellation. Run `ck account login` on that computer then."
        }
        "enrollment_already_active" => {
            "This device is in already, so its request can no longer be cancelled. To end its access, remove it: `ck account devices remove <name>` for a computer in your account, `ck callosum devices remove <device>` for Connected Devices."
        }
        "enrollment_conflict" => "The request changed on the server. Run the command again to read its current state.",
        "enrollment_cooldown" => {
            "A request of this computer was cancelled less than 24 hours ago. The account accepts a new one only 24 hours after the cancellation. Run `ck account login` again then."
        }
        "pending_limit" => {
            "This account already has five device requests waiting. Approve or cancel one before adding another."
        }
        "enrollment_not_found" => {
            "This request does not exist for this account. It may have been cancelled and cleaned up. Run `ck account devices list`."
        }
        "removal_not_found" => "This removal does not exist for this account. Run `ck account devices list`.",
        "removal_conflict" => {
            "This removal changed on the server. Run `ck account devices list` and read its current state before retrying."
        }
        "removal_already_decided" => {
            "This removal was already decided. Run `ck account devices list` to see how it ended."
        }
        "merge_not_found" => "This account merge does not exist for this account.",
        "merge_already_committed" => "This account merge already finished, so it can no longer be vetoed.",
        "notice_not_found" => "This notice is no longer in this computer's inbox.",
        "notice_changed" => "The notice changed on the server. Run `ck account devices list` again.",
        "challenge_expired" | "challenge_spent" => {
            "This confirmation can't be used any more. Run the command again for a new one."
        }
        "approver_removed" | "approver_changed" => {
            "This computer's approval authority changed, so the signature was not accepted. Sign in again on a current device."
        }
        "signature_invalid" => "The signature was not accepted. Run the command again on a current device.",
        "device_approval_required" => {
            "This action needs an active, approving device. Sign in as a current device, or wait for the 48-hour wait to pass."
        }
        "signin_context_required" => {
            "This account needs a fresh sign-in that records how you signed in. Run `ck account login` again with this version of ck account."
        }
        "account_not_active" => "This CortexKit account is not active, so its devices cannot change.",
        "account_check_unavailable" | "approval_unavailable" => {
            "The account service cannot confirm this action right now. Nothing changed; try again shortly."
        }
        "activation_pending" => {
            "Approval is recorded and activation is still in progress. Try again in a minute."
        }
        "rate_limited" | "challenge_limit" => "Too many attempts. Wait for the delay the server reports, then try again.",
        "sequence_exhausted" => "This account's counters need an operator repair before the action can be recorded.",
        "step_up_required" => "This action needs a fresh sign-in and its confirmation on this computer.",
        "machine_action_forbidden" => "A machine credential cannot request this action; it needs your fresh sign-in.",
        _ => return None,
    })
}

/// The reply to `GET /v1/machine/enrollments/:id`: one enrollment view and the server's
/// hint for the next status read.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentStatus {
    pub enrollment: EnrollmentView,
    #[serde(deserialize_with = "small_integer")]
    pub retry_after_s: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshReply {
    #[serde(
        rename = "enrollment_token",
        deserialize_with = "crate::client::secret"
    )]
    pub token: zeroize::Zeroizing<String>,
    #[serde(deserialize_with = "crate::device_scalar::decimal_string")]
    pub expires_at_ms: String,
}

impl RefreshReply {
    /// The refreshed token and, when the server reports a usable time, its expiry.
    pub fn parsed(self) -> (zeroize::Zeroizing<String>, Option<u64>) {
        (
            self.token,
            decimal_value("expires_at_ms", &self.expires_at_ms).ok(),
        )
    }
}

/// An optional rollout hint that some list replies carry. It is read, ignored, and
/// never allowed to make an otherwise-unknown member acceptable.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    #[allow(dead_code)]
    feature: String,
    #[serde(rename = "candidate")]
    #[allow(dead_code)]
    candidate: bool,
}

/// One page of a list facade. `cursor` is the opaque next page or null for the end.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentList {
    pub enrollments: Vec<EnrollmentView>,
    pub cursor: Option<Cursor>,
    #[serde(default)]
    pub candidates: Option<Vec<Candidate>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalList {
    pub removals: Vec<RemovalView>,
    pub cursor: Option<Cursor>,
}

/// At 50 notices a page, far more than one computer's inbox holds.
const MAX_NOTICE_PAGES: usize = 40;
const MAX_ROSTER_PAGES: usize = 40;
const MAX_ROSTER_BYTES: usize = 4 * 1024 * 1024;
const MAX_ROSTER_ITEMS: usize = 2_000;
const MAX_CURSOR_BYTES: usize = 1024;

struct PageBudget {
    bytes: usize,
    items: usize,
    seen: std::collections::BTreeSet<String>,
}

impl Default for PageBudget {
    fn default() -> Self {
        Self {
            bytes: MAX_ROSTER_BYTES,
            items: MAX_ROSTER_ITEMS,
            seen: Default::default(),
        }
    }
}

impl PageBudget {
    fn record(
        &mut self,
        bytes: usize,
        items: usize,
        next: Option<Cursor>,
    ) -> Result<Option<Cursor>> {
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .ok_or(ApprovalError::Invalid)?;
        self.items = self
            .items
            .checked_sub(items)
            .ok_or(ApprovalError::Invalid)?;
        let next = next.filter(|cursor| !cursor.as_str().is_empty());
        if let Some(cursor) = &next {
            if cursor.as_str().len() > MAX_CURSOR_BYTES || !self.seen.insert(cursor.0.clone()) {
                return Err(ApprovalError::Invalid);
            }
        }
        Ok(next)
    }
}

fn page_path(route: &str, cursor: Option<&Cursor>) -> String {
    match cursor {
        None => route.to_owned(),
        Some(next) => with_query(route, &[("cursor", next.as_str())]),
    }
}

/// Encodes each value, so that an opaque cursor arrives as the service sent it and never
/// adds query syntax of its own.
fn with_query(route: &str, members: &[(&str, &str)]) -> String {
    let mut url = url_query();
    url.query_pairs_mut().extend_pairs(members);
    format!("{route}?{}", url.query().unwrap_or_default())
}

fn url_query() -> reqwest::Url {
    reqwest::Url::parse("https://localhost/").expect("fixed query builder URL")
}

#[cfg(test)]
#[test]
fn roster_budget_rejects_repeated_cursors_and_exhausted_bytes_or_items() {
    let mut budget = PageBudget::default();
    for next in ["one", "two"] {
        assert!(budget
            .record(1, 1, Some(Cursor(next.into())))
            .unwrap()
            .is_some());
    }
    assert!(budget.record(1, 1, Some(Cursor("one".into()))).is_err());
    assert!(PageBudget::default()
        .record(MAX_ROSTER_BYTES + 1, 0, None)
        .is_err());
    assert!(PageBudget::default()
        .record(0, MAX_ROSTER_ITEMS + 1, None)
        .is_err());
    assert_eq!(
        page_path("/list", Some(&Cursor("a&b=c".into()))),
        "/list?cursor=a%26b%3Dc"
    );
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoticeList {
    pub notices: Vec<crate::notice::InboxNotice>,
    pub cursor: Option<Cursor>,
}

/// Held links have no pagination: cursor is required and must be JSON null.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeList {
    pub merges: Vec<MergeView>,
    pub cursor: (),
}

/// The server sends an opaque cursor, which this client carries forward unchanged and
/// never interprets.
#[derive(Clone, Debug, Deserialize)]
#[serde(transparent)]
pub struct Cursor(String);

impl Cursor {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentReply {
    pub enrollment: EnrollmentView,
    pub retry_after_s: Option<u64>,
}

/// A reply to an action endpoint: exactly `{enrollment:EnrollmentView}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionReply {
    pub enrollment: EnrollmentView,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalReply {
    pub removal: RemovalView,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeReply {
    pub merge: MergeView,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckReply {
    pub acknowledged: bool,
    pub notice_id: String,
    #[serde(deserialize_with = "crate::device_scalar::decimal_string")]
    pub server_seq: String,
}

/// The three shapes `DELETE /v1/machine/keys/:key_id` can return (section 14).
#[derive(Debug)]
pub enum DeleteReply {
    Pending(Box<RemovalView>),
    Retiring(Box<RemovalView>),
    Revoked,
}

impl DeleteReply {
    pub fn decode(body: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Revoked {
            revoked: bool,
            relay_propagation: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Scheduled {
            status: String,
            removal: RemovalView,
        }

        // Decode each closed shape from the original bytes: a Value would discard
        // duplicate object members before the shape checks can reject them.
        if let Ok(reply) = serde_json::from_slice::<Revoked>(body) {
            return if reply.revoked && reply.relay_propagation == "pending" {
                Ok(Self::Revoked)
            } else {
                Err(ApprovalError::Invalid)
            };
        }
        let reply: Scheduled = serde_json::from_slice(body).map_err(|_| ApprovalError::Invalid)?;
        reply
            .removal
            .validate()
            .map_err(|_| ApprovalError::Invalid)?;
        match reply.status.as_str() {
            "pending" if reply.removal.state == "pending" => {
                Ok(Self::Pending(Box::new(reply.removal)))
            }
            "retiring"
                if matches!(
                    reply.removal.state.as_str(),
                    "retiring" | "removed" | "rotated"
                ) =>
            {
                Ok(Self::Retiring(Box::new(reply.removal)))
            }
            _ => Err(ApprovalError::Invalid),
        }
    }
}

/// The immutable operation identity, shared by selection, signing and completion
/// checks. State versions deliberately do not belong here: a successful action
/// can advance them without changing the operation it completes.
#[derive(PartialEq, Eq)]
pub(crate) enum OperationContext<'a> {
    Enrollment {
        account: &'a str,
        id: &'a str,
        roster: &'a str,
        target: &'a str,
        ed25519: &'a str,
        x25519: Option<&'a str>,
        /// A pair's vault key id and public key, compared like the other keys.
        machine: Option<(&'a str, &'a str)>,
        predecessor: Option<(&'a str, &'a str, &'a str)>,
    },
    Removal {
        account: &'a str,
        id: &'a str,
        kind: &'a str,
        roster: &'a str,
        target: &'a str,
        generation: &'a str,
        ed25519: &'a str,
        x25519: Option<&'a str>,
    },
    Merge {
        id: &'a str,
        primary: &'a str,
        primary_generation: &'a str,
        secondary: &'a str,
        secondary_generation: &'a str,
    },
}

impl<'a> OperationContext<'a> {
    pub(crate) fn enrollment(v: &'a EnrollmentView) -> Self {
        Self::Enrollment {
            account: &v.account,
            id: &v.enrollment_id,
            roster: &v.roster,
            target: &v.device_id,
            ed25519: &v.ed25519_pubkey_hex,
            x25519: v.x25519_pubkey_hex.as_deref(),
            machine: v
                .machine
                .as_ref()
                .map(|m| (m.key_id.as_str(), m.ed25519_pubkey_hex.as_str())),
            predecessor: v.predecessor.as_ref().map(|p| {
                (
                    p.device_id.as_str(),
                    p.approval_generation.as_str(),
                    p.approval_fingerprint.as_str(),
                )
            }),
        }
    }

    pub(crate) fn action(c: &'a ActionChallenge) -> Self {
        Self::Enrollment {
            account: &c.account,
            id: &c.enrollment_id,
            roster: &c.target_roster,
            target: &c.target_device_id,
            ed25519: &c.ed25519_pubkey_hex,
            x25519: c.x25519_pubkey_hex.as_deref(),
            machine: c
                .machine
                .as_ref()
                .map(|m| (m.key_id.as_str(), m.ed25519_pubkey_hex.as_str())),
            predecessor: c.predecessor.as_ref().map(|p| {
                (
                    p.device_id.as_str(),
                    p.approval_generation.as_str(),
                    p.approval_fingerprint.as_str(),
                )
            }),
        }
    }

    pub(crate) fn removal_view(v: &'a RemovalView) -> Self {
        Self::Removal {
            account: &v.account,
            id: &v.removal_id,
            kind: &v.kind,
            roster: &v.target_roster,
            target: &v.target_device_id,
            generation: &v.target_approval_generation,
            ed25519: &v.ed25519_pubkey_hex,
            x25519: v.x25519_pubkey_hex.as_deref(),
        }
    }

    pub(crate) fn removal(c: &'a RemovalChallenge) -> Self {
        Self::Removal {
            account: &c.account,
            id: &c.removal_id,
            kind: &c.kind,
            roster: &c.target_roster,
            target: &c.target_device_id,
            generation: &c.target_approval_generation,
            ed25519: &c.ed25519_pubkey_hex,
            x25519: c.x25519_pubkey_hex.as_deref(),
        }
    }

    pub(crate) fn merge_view(v: &'a MergeView) -> Self {
        Self::Merge {
            id: &v.merge_id,
            primary: &v.primary_account,
            primary_generation: &v.primary_lifecycle_generation,
            secondary: &v.secondary_account,
            secondary_generation: &v.secondary_lifecycle_generation,
        }
    }

    pub(crate) fn merge(c: &'a MergeChallenge) -> Self {
        Self::Merge {
            id: &c.merge_id,
            primary: &c.primary_account,
            primary_generation: &c.primary_lifecycle_generation,
            secondary: &c.secondary_account,
            secondary_generation: &c.secondary_lifecycle_generation,
        }
    }

    fn bind(&self, local_account: &str, selected_id: &str) -> Result<()> {
        let (account_matches, id) = match self {
            Self::Enrollment { account, id, .. } | Self::Removal { account, id, .. } => {
                (*account == local_account, *id)
            }
            Self::Merge {
                primary,
                secondary,
                id,
                ..
            } => (
                *primary == local_account || *secondary == local_account,
                *id,
            ),
        };
        if account_matches && id == selected_id {
            Ok(())
        } else {
            Err(ApprovalError::Invalid)
        }
    }

    fn confirm(
        &self,
        expected: &Self,
        validation: std::result::Result<(), crate::notice::ViewError>,
        state: &str,
        required_state: Option<&str>,
    ) -> Result<()> {
        if validation.is_ok()
            && self == expected
            && required_state.is_none_or(|required| state == required)
        {
            Ok(())
        } else {
            Err(ApprovalError::Invalid)
        }
    }
}

/// An active machine principal, which is a machine key plus the account-audience worker
/// bearer minted from it. The bearer expires within fifteen minutes, so each command
/// asks for a fresh one through the existing exchange.
pub struct Principal {
    pub machine: Machine,
    pub jwt: zeroize::Zeroizing<String>,
}

/// What a removal would take, independent of whether it removes the whole computer.
pub struct RemovalImpact {
    pub scope: RemovalScope,
    pub entries: Vec<RemovalEntry>,
    pub last_approver: bool,
}

impl RemovalImpact {
    fn read(metadata: ReplyMetadata, target_key_id: &str, actor_key_id: &str) -> OtherResult<Self> {
        let ReplyHeader::Present(scope) = metadata.removal_scope else {
            return Err(OtherRemovalError::Invalid);
        };
        let ReplyHeader::Present(entries) =
            metadata.entries_for_other(scope, target_key_id, actor_key_id)
        else {
            return Err(OtherRemovalError::Invalid);
        };
        let last_approver = match metadata.last_approver {
            ReplyHeader::Absent => false,
            ReplyHeader::Present(()) => true,
            ReplyHeader::Malformed => return Err(OtherRemovalError::Invalid),
        };
        Ok(Self {
            scope,
            entries: entries.to_vec(),
            last_approver,
        })
    }

    fn differs_from(&self, start: &Self) -> bool {
        self.scope != start.scope
            || self.last_approver != start.last_approver
            || self.entries.len() != start.entries.len()
            || {
                // Both lists are distinct already. Compare the sets here, but retain
                // the challenge's wire order for verifying the decision.
                let earlier: std::collections::HashSet<_> = start.entries.iter().collect();
                self.entries.iter().any(|entry| !earlier.contains(entry))
            }
    }
}

/// A decision verified against the signed challenge, in the challenge's entry order.
pub struct VerifiedOtherRemoval {
    pub removal: RemovalView,
    pub scope: RemovalScope,
    pub entries: Vec<RemovalEntry>,
}

/// The service's exact refusal row; `General` uses the ordinary client error and wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtherRemovalRefusal {
    Changed,
    TargetNotFound,
    RemovalSelf,
    StartMachineNotFound,
    StartMachineRevoked,
    MachineRevoked,
    ConfirmationInvalid,
    ConfirmationSpent,
    NotSupported,
    General,
}

#[derive(Debug, thiserror::Error)]
pub enum OtherRemovalError {
    #[error("The account service returned a malformed or mismatched removal reply. Nothing was removed.")]
    Invalid,
    #[error("The confirmation is too old. Nothing was removed. Run the command again.")]
    Expired,
    #[error("Nothing was removed.")]
    NotConfirmed,
    #[error(transparent)]
    Handoff(#[from] RemovalHandoffError),
    #[error(transparent)]
    Completion(#[from] RemovalCompletionError),
    #[error("{0} Nothing was removed.")]
    Machine(#[source] Error),
    #[error("{error} Nothing was removed.")]
    Refused {
        row: OtherRemovalRefusal,
        #[source]
        error: ClientError,
    },
    #[error("{0}")]
    Terminal(#[source] TerminalRefusal),
    #[error("The removal result could not be verified.")]
    Uncertain,
    #[error("{0}")]
    UncertainTerminal(#[source] TerminalRefusal),
}

type OtherResult<T> = std::result::Result<T, OtherRemovalError>;

struct OtherRemoval<'a> {
    client: &'a AccountClient,
    principal: &'a Principal,
    actor_key_id: &'a str,
    key_id: &'a str,
    public_key: &'a str,
}

/// A sign-in with checked scope and entries. Deliver its impact before starting the hand-back.
pub struct StartedOtherRemoval<'a, S> {
    target: OtherRemoval<'a>,
    start: Start,
    impact: RemovalImpact,
    handoff: Handoff,
    ephemeral: &'a S,
}

/// A challenge bound to the selected computer and the renewed machine bearer.
pub struct ChallengedOtherRemoval<'a> {
    target: OtherRemoval<'a>,
    start_impact: RemovalImpact,
    impact: RemovalImpact,
    challenge: RemovalChallenge,
    transcript: Vec<u8>,
    expires_at_ms: u64,
    attestation_expires_at_s: u64,
    bearer: Zeroizing<String>,
}

/// Only an answer to a fresh question about the changed impact counts here.
pub enum OtherRemovalConfirmation {
    NotGiven,
    ConfirmedChangedImpact,
}

impl Principal {
    pub async fn new(
        client: &AccountClient,
        machine: Machine,
        signer: &impl MachineSigner,
    ) -> Result<Self> {
        let jwt = machine
            .exchange(client, signer, crate::machine::ACCOUNT_AUD)
            .await?;
        Ok(Self { machine, jwt })
    }

    /// Starts a removal sign-in using the bearer of this computer, not a human token.
    /// `target_public_key` must come from the selected account key-list row.
    pub async fn start_other_removal<'a, S: MachineSigner>(
        &'a self,
        client: &'a AccountClient,
        target_key_id: &'a str,
        target_public_key: &'a str,
        ephemeral: &'a S,
        handoff: Handoff,
        method: LoginMethod,
    ) -> OtherResult<StartedOtherRemoval<'a, S>> {
        let account = &self.machine.account;
        let actor_key_id = self
            .machine
            .key_id
            .as_deref()
            .ok_or(OtherRemovalError::Invalid)?;
        if target_key_id == actor_key_id
            || validate_ulid("account", account).is_err()
            || validate_ulid("actor_device_id", actor_key_id).is_err()
            || validate_ulid("target_key_id", target_key_id).is_err()
            || validate_hex32("public_key", target_public_key).is_err()
        {
            return Err(OtherRemovalError::Invalid);
        }
        let public = ephemeral.public_key().map_err(OtherRemovalError::Machine)?;
        validate_hex32("ed25519_pubkey_hex", &public).map_err(|_| OtherRemovalError::Invalid)?;
        let mut body = json!({
            "method": method.as_str(),
            "ed25519_pubkey_hex": public,
            "operation": "machine_revoke_other",
            "target": {"account": account, "key_id": target_key_id},
            "mutation_body": {},
        });
        handoff.fields(&mut body);
        let response = client
            .other_removal_step("/v1/machine/step-up/start", &body, &self.jwt, None)
            .await
            .map_err(|error| request_failure(error, false))?;
        if !response.reply.status.is_success() {
            return Err(other_refusal(response.reply, RemovalPhase::Start));
        }
        let target = OtherRemoval {
            client,
            principal: self,
            actor_key_id,
            key_id: target_key_id,
            public_key: target_public_key,
        };
        let impact = RemovalImpact::read(response.metadata, target.key_id, target.actor_key_id)?;
        let start = read_object(&response.reply.body).ok_or(OtherRemovalError::Invalid)?;
        machine::validate_start(client, &start, handoff.listener.is_none())
            .map_err(|_| OtherRemovalError::Invalid)?;
        Ok(StartedOtherRemoval {
            target,
            start,
            impact,
            handoff,
            ephemeral,
        })
    }

    async fn send<T: serde::de::DeserializeOwned>(
        &self,
        client: &AccountClient,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T> {
        Ok(client
            .machine_request(method, path, body, Some(&self.jwt), None)
            .await?)
    }

    /// Reads the durable notice inbox page by page until a page comes back empty. The
    /// cursor is a resume position, not an end marker: the server returns one with
    /// every page, an empty last page included, and `null` only for an inbox that has
    /// never held a notice. Following it until it disappears would ask forever. The
    /// page limit only guards against a server that never sends an empty page.
    pub async fn inbox(&self, client: &AccountClient) -> Result<Vec<crate::notice::InboxNotice>> {
        let mut notices = Vec::new();
        let mut cursor: Option<Cursor> = None;
        let mut accept_deletion = true;
        for _ in 0..MAX_NOTICE_PAGES {
            let page: NoticeList = loop {
                let route = "/v1/machine/notices";
                let path = if accept_deletion {
                    let mut members = vec![("accept", crate::deletion::NOTICE_KIND)];
                    members.extend(cursor.as_ref().map(|next| ("cursor", next.as_str())));
                    with_query(route, &members)
                } else {
                    page_path(route, cursor.as_ref())
                };
                match self.send(client, Method::GET, &path, None).await {
                    Err(ApprovalError::Client(ClientError::Api { status, code, .. }))
                        if accept_deletion
                            && status == StatusCode::BAD_REQUEST
                            && code == "invalid_request" =>
                    {
                        // Older account servers reject the deletion opt-in. Until they are
                        // updated, retry this page and any remaining ones without the opt-in.
                        accept_deletion = false;
                    }
                    result => break result?,
                }
            };
            if page.notices.is_empty() {
                return Ok(notices);
            }
            notices.extend(page.notices);
            match page.cursor {
                Some(next) if !next.as_str().is_empty() => cursor = Some(next),
                _ => return Ok(notices),
            }
        }
        Err(ApprovalError::Invalid)
    }

    /// Acknowledges one shown notice, receipt only, with its own family's closed body.
    pub async fn ack(&self, client: &AccountClient, notice: &MachineNotice) -> Result<AckReply> {
        let reply: AckReply = self
            .send(
                client,
                Method::POST,
                &format!("/v1/machine/notices/{}/ack", notice.notice_id),
                Some(&notice.ack_body()),
            )
            .await?;
        if !reply.acknowledged
            || reply.notice_id != notice.notice_id
            || reply.server_seq != notice.server_seq
        {
            return Err(ApprovalError::Invalid);
        }
        Ok(reply)
    }

    pub(crate) async fn enrollments(&self, client: &AccountClient) -> Result<Vec<EnrollmentView>> {
        let mut enrollments = Vec::new();
        let mut budget = PageBudget::default();
        let mut cursor = None;
        for _ in 0..MAX_ROSTER_PAGES {
            let path = page_path("/v1/machine/approvals", cursor.as_ref());
            let (page, bytes): (EnrollmentList, _) =
                client.roster_page(&path, &self.jwt, budget.bytes).await?;
            cursor = budget.record(bytes, page.enrollments.len(), page.cursor)?;
            for view in page.enrollments {
                view.validate().map_err(|_| ApprovalError::Invalid)?;
                OperationContext::enrollment(&view)
                    .bind(&self.machine.account, &view.enrollment_id)?;
                enrollments.push(view);
            }
            if cursor.is_none() {
                return Ok(enrollments);
            }
        }
        Err(ApprovalError::Invalid)
    }

    pub(crate) async fn removals(&self, client: &AccountClient) -> Result<Vec<RemovalView>> {
        let mut removals = Vec::new();
        let mut budget = PageBudget::default();
        let mut cursor = None;
        for _ in 0..MAX_ROSTER_PAGES {
            let path = page_path("/v1/machine/removals", cursor.as_ref());
            let (page, bytes): (RemovalList, _) =
                client.roster_page(&path, &self.jwt, budget.bytes).await?;
            cursor = budget.record(bytes, page.removals.len(), page.cursor)?;
            for view in page.removals {
                view.validate().map_err(|_| ApprovalError::Invalid)?;
                OperationContext::removal_view(&view)
                    .bind(&self.machine.account, &view.removal_id)?;
                removals.push(view);
            }
            if cursor.is_none() {
                return Ok(removals);
            }
        }
        Err(ApprovalError::Invalid)
    }

    async fn action_challenge(
        &self,
        client: &AccountClient,
        action: Action,
        view: &EnrollmentView,
    ) -> Result<ActionChallenge> {
        let target = view.target().map_err(|_| ApprovalError::Invalid)?;
        let body = json!({
            "action": action.word(),
            "target_roster": view.roster,
            "target_approval_fingerprint": target.approval_fingerprint,
            "enrollment_version": view.state_version,
        });
        let challenge: ActionChallenge = self
            .send(
                client,
                Method::POST,
                &format!("/v1/machine/approvals/{}/challenge", view.enrollment_id),
                Some(&body),
            )
            .await?;
        Ok(challenge)
    }

    /// Signs an approve or cancel challenge with the local machine key and submits it.
    /// The caller has already compared the challenge against what it displayed.
    pub async fn sign_action(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        action: Action,
        challenge: &ActionChallenge,
    ) -> Result<EnrollmentView> {
        OperationContext::action(challenge)
            .bind(&self.machine.account, &challenge.enrollment_id)?;
        if challenge.action != action.word() {
            return Err(ApprovalError::Invalid);
        }
        let key_id = self.key_id()?;
        let bytes = action_transcript(challenge, key_id)?;
        let signature = if matches!(action, Action::Approve) {
            let signature = signer.sign_device_approval(&bytes)?;
            if signature.public_key_hex != self.machine.public_key_hex {
                return Err(Error::Vault.into());
            }
            // Only the service decides whether the answer came too late. This computer's
            // clock may be wrong, and would then refuse every approval.
            signature.signature_hex
        } else {
            self.sign(signer, &bytes)?
        };
        let reply: ActionReply = self
            .send(
                client,
                Method::POST,
                &format!(
                    "/v1/machine/approvals/{}/{}",
                    challenge.enrollment_id,
                    action.word()
                ),
                Some(&json!({"challenge_id": challenge.challenge_id, "signature": signature})),
            )
            .await?;
        OperationContext::enrollment(&reply.enrollment).confirm(
            &OperationContext::action(challenge),
            reply.enrollment.validate(),
            &reply.enrollment.state,
            Some(match action {
                Action::Approve => "active",
                Action::Cancel => "cancelled",
            }),
        )?;
        Ok(reply.enrollment)
    }

    pub fn key_id(&self) -> Result<&str> {
        self.machine
            .key_id
            .as_deref()
            .ok_or(Error::NotEnrolled.into())
    }

    fn sign(
        &self,
        signer: &impl MachineSigner,
        bytes: &[u8],
    ) -> std::result::Result<String, Error> {
        let signature = signer.sign(bytes)?;
        if signature.public_key_hex != self.machine.public_key_hex {
            return Err(Error::Vault);
        }
        Ok(signature.signature_hex)
    }

    /// The fresh challenge for an approve or cancel, which the caller re-checks against
    /// the fields it displayed before signing.
    pub async fn challenge_enrollment(
        &self,
        client: &AccountClient,
        action: Action,
        view: &EnrollmentView,
    ) -> Result<ActionChallenge> {
        self.action_challenge(client, action, view).await
    }

    /// Requests a challenge bound to this machine, whose signature authenticates
    /// the self-revocation without requiring a fresh human sign-in.
    pub async fn self_removal_challenge(
        &self,
        client: &AccountClient,
    ) -> Result<(RemovalChallenge, bool)> {
        let body = json!({
            "account": self.machine.account,
            "target_roster": "machine",
            "target_device_id": self.key_id()?,
            "actor_key_id": "-",
            "kind": "revoke",
        });
        let response = client
            .machine_raw_with_metadata(
                Method::POST,
                "/v1/machine/removals/self/challenge",
                Some(&body),
                Some(&self.jwt),
                None,
            )
            .await?;
        if !response.reply.status.is_success() {
            return Err(response.reply.api_error().into());
        }
        let challenge = serde_json::from_slice(&response.reply.body)
            .map_err(crate::client::ClientError::MalformedResponse)?;
        self.self_removal_bytes(&challenge)?;
        let last_approver = match response.metadata.last_approver {
            crate::client::ReplyHeader::Absent => false,
            crate::client::ReplyHeader::Present(()) => true,
            crate::client::ReplyHeader::Malformed => return Err(ApprovalError::Invalid),
        };
        Ok((challenge, last_approver))
    }

    fn self_removal_bytes(&self, challenge: &RemovalChallenge) -> Result<Vec<u8>> {
        let expected = OperationContext::Removal {
            account: &self.machine.account,
            id: &challenge.removal_id,
            kind: "revoke",
            roster: "machine",
            target: self.key_id()?,
            generation: &challenge.actor_approval_generation,
            ed25519: &self.machine.public_key_hex,
            x25519: None,
        };
        if OperationContext::removal(challenge) != expected || challenge.action != "authorize" {
            return Err(ApprovalError::Invalid);
        }
        let bytes = removal_transcript(challenge, self.key_id()?)?;
        if bytes != challenge.transcript.as_bytes() {
            return Err(ApprovalError::Invalid);
        }
        Ok(bytes)
    }

    pub async fn challenge_removal(
        &self,
        client: &AccountClient,
        action: RemovalAction,
        view: &RemovalView,
    ) -> Result<RemovalChallenge> {
        let target = view.target().map_err(|_| ApprovalError::Invalid)?;
        let body = json!({
            "action": action.word(),
            "removal_version": view.state_version,
            "target_approval_fingerprint": target.approval_fingerprint,
        });
        let challenge: RemovalChallenge = self
            .send(
                client,
                Method::POST,
                &format!("/v1/machine/removals/{}/challenge", view.removal_id),
                Some(&body),
            )
            .await?;
        Ok(challenge)
    }

    /// Signs a removal challenge and submits it to `authorize` or `cancel`.
    pub async fn sign_removal(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        action: RemovalAction,
        challenge: &RemovalChallenge,
        self_revoke: bool,
    ) -> Result<RemovalView> {
        OperationContext::removal(challenge).bind(&self.machine.account, &challenge.removal_id)?;
        if challenge.action != action.word() {
            return Err(ApprovalError::Invalid);
        }
        let bytes = if self_revoke {
            self.self_removal_bytes(challenge)?
        } else {
            removal_transcript(challenge, self.key_id()?)?
        };
        let signature = self.sign(signer, &bytes)?;
        let path = if self_revoke {
            "/v1/machine/removals/self".to_string()
        } else {
            format!(
                "/v1/machine/removals/{}/{}",
                challenge.removal_id,
                action.word()
            )
        };
        let reply: RemovalReply = self
            .send(
                client,
                Method::POST,
                &path,
                Some(&json!({"challenge_id": challenge.challenge_id, "signature": signature})),
            )
            .await?;
        OperationContext::removal_view(&reply.removal).confirm(
            &OperationContext::removal(challenge),
            reply.removal.validate(),
            &reply.removal.state,
            match action {
                RemovalAction::Cancel => Some("cancelled"),
                RemovalAction::Authorize => None,
            },
        )?;
        Ok(reply.removal)
    }

    pub async fn merges(&self, client: &AccountClient) -> Result<Vec<MergeView>> {
        let reply: MergeList = self
            .send(client, Method::GET, "/v1/machine/merges", None)
            .await?;
        for view in &reply.merges {
            view.validate().map_err(|_| ApprovalError::Invalid)?;
            if !matches!(view.state.as_str(), "pending" | "closing")
                || (view.primary_account != self.machine.account
                    && view.secondary_account != self.machine.account)
            {
                return Err(ApprovalError::Invalid);
            }
        }
        Ok(reply.merges)
    }

    pub async fn merge(&self, client: &AccountClient, merge_id: &str) -> Result<MergeView> {
        validate_ulid("merge_id", merge_id).map_err(TranscriptError::from)?;
        let reply: MergeReply = self
            .send(
                client,
                Method::GET,
                &format!("/v1/machine/merges/{merge_id}"),
                None,
            )
            .await?;
        reply.merge.validate().map_err(|_| ApprovalError::Invalid)?;
        OperationContext::merge_view(&reply.merge).bind(&self.machine.account, merge_id)?;
        Ok(reply.merge)
    }

    pub async fn challenge_merge(
        &self,
        client: &AccountClient,
        view: &MergeView,
    ) -> Result<MergeChallenge> {
        let challenge: MergeChallenge = self
            .send(
                client,
                Method::POST,
                &format!("/v1/machine/merges/{}/challenge", view.merge_id),
                Some(&json!({"merge_version": view.state_version})),
            )
            .await?;
        Ok(challenge)
    }

    pub async fn sign_merge(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        challenge: &MergeChallenge,
    ) -> Result<MergeView> {
        OperationContext::merge(challenge).bind(&self.machine.account, &challenge.merge_id)?;
        if challenge.actor_account != self.machine.account {
            return Err(ApprovalError::Invalid);
        }
        let bytes = merge_transcript(challenge, self.key_id()?)?;
        let signature = self.sign(signer, &bytes)?;
        let reply: MergeReply = self
            .send(
                client,
                Method::POST,
                &format!("/v1/machine/merges/{}/cancel", challenge.merge_id),
                Some(&json!({"challenge_id": challenge.challenge_id, "signature": signature})),
            )
            .await?;
        OperationContext::merge_view(&reply.merge).confirm(
            &OperationContext::merge(challenge),
            reply.merge.validate(),
            &reply.merge.state,
            Some("cancelled"),
        )?;
        Ok(reply.merge)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Approve,
    Cancel,
}

impl Action {
    pub fn word(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Cancel => "cancel",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemovalAction {
    Authorize,
    Cancel,
}

impl<'a, S: MachineSigner> StartedOtherRemoval<'a, S> {
    pub fn impact(&self) -> &RemovalImpact {
        &self.impact
    }

    /// The start reply can be used to keep its private values out of display labels.
    pub fn start_reply(&self) -> &Start {
        &self.start
    }

    /// Receives the browser answer, completes the sign-in and asks for a signed removal
    /// challenge. The old bearer is never used after completion, even if renewal fails.
    pub async fn challenge(
        self,
        signer: &impl MachineSigner,
        no_browser: bool,
    ) -> OtherResult<ChallengedOtherRemoval<'a>> {
        let Self {
            target,
            start,
            impact: start_impact,
            handoff,
            ephemeral,
        } = self;
        let machine = &target.principal.machine;
        let client = target.client;
        let handback = handoff.receive_removal(client, &start, no_browser).await?;
        let attestation =
            machine::complete_removal(client, ephemeral, handback, &machine.account, target.key_id)
                .await?;
        let bearer = machine
            .exchange(client, signer, machine::ACCOUNT_AUD)
            .await
            .map_err(OtherRemovalError::Machine)?;
        let attestation_expires_at_s = attestation.expires_at_s();
        if machine::now_ms() / 1000 >= attestation_expires_at_s {
            return Err(OtherRemovalError::Expired);
        }
        let response = client
            .other_removal_step(
                "/v1/machine/removals/other/challenge",
                &json!({"target_key_id": target.key_id}),
                &bearer,
                Some(attestation.header_value()),
            )
            .await
            .map_err(|error| request_failure(error, false))?;
        if !response.reply.status.is_success() {
            return Err(other_refusal(response.reply, RemovalPhase::Challenge));
        }
        let impact = RemovalImpact::read(response.metadata, target.key_id, target.actor_key_id)?;
        let challenge: RemovalChallenge =
            read_object(&response.reply.body).ok_or(OtherRemovalError::Invalid)?;
        if challenge.account != machine.account
            || challenge.target_roster != "machine"
            || challenge.target_device_id != target.key_id
            || challenge.ed25519_pubkey_hex != target.public_key
            || challenge.removal_version != "1"
            || challenge.kind != "revoke"
            || challenge.action != "authorize"
        {
            return Err(OtherRemovalError::Invalid);
        }
        let transcript = removal_transcript(&challenge, target.actor_key_id)
            .map_err(|_| OtherRemovalError::Invalid)?;
        if transcript != challenge.transcript.as_bytes() {
            return Err(OtherRemovalError::Invalid);
        }
        let expires_at_ms = challenge
            .expires_at_ms
            .parse()
            .map_err(|_| OtherRemovalError::Invalid)?;
        if machine::now_ms() >= expires_at_ms {
            return Err(OtherRemovalError::Expired);
        }
        Ok(ChallengedOtherRemoval {
            target,
            start_impact,
            impact,
            challenge,
            transcript,
            expires_at_ms,
            attestation_expires_at_s,
            bearer,
        })
    }
}

impl ChallengedOtherRemoval<'_> {
    /// Returns the start and challenge impacts when a new confirmation is required.
    pub fn changed_impact(&self) -> Option<(&RemovalImpact, &RemovalImpact)> {
        self.impact
            .differs_from(&self.start_impact)
            .then_some((&self.start_impact, &self.impact))
    }

    /// Signs only this challenge. If the reply is lost, the one allowed repeat sends
    /// the identical signed body and never signs again, even if time has passed.
    pub async fn decide(
        self,
        signer: &impl MachineSigner,
        confirmation: OtherRemovalConfirmation,
    ) -> OtherResult<VerifiedOtherRemoval> {
        if matches!(confirmation, OtherRemovalConfirmation::NotGiven)
            && self.changed_impact().is_some()
        {
            return Err(OtherRemovalError::NotConfirmed);
        }
        // The local check stops signing an already expired challenge or proof. The
        // service decides by its own clock.
        let now = machine::now_ms();
        if now >= self.expires_at_ms || now / 1000 >= self.attestation_expires_at_s {
            return Err(OtherRemovalError::Expired);
        }
        let signature = Zeroizing::new(
            self.target
                .principal
                .sign(signer, &self.transcript)
                .map_err(OtherRemovalError::Machine)?,
        );
        #[derive(Serialize)]
        struct Decision<'a> {
            challenge_id: &'a str,
            signature: &'a str,
        }
        let body = Zeroizing::new(
            serde_json::to_vec(&Decision {
                challenge_id: &self.challenge.challenge_id,
                signature: &signature,
            })
            .map_err(|_| OtherRemovalError::Invalid)?,
        );
        let client = self.target.client;
        let reply = match client.other_removal_decision(&body, &self.bearer).await {
            Ok(reply) if reply.status.is_success() => reply,
            Ok(reply) => return Err(other_refusal(reply, RemovalPhase::Decision)),
            Err(error) if error.lost_reply() => {
                match client.other_removal_decision(&body, &self.bearer).await {
                    Ok(reply) if reply.status.is_success() => reply,
                    Err(RemovalRequestError::Terminal(terminal)) => {
                        return Err(OtherRemovalError::UncertainTerminal(terminal))
                    }
                    _ => return Err(OtherRemovalError::Uncertain),
                }
            }
            Err(error) => return Err(request_failure(error, true)),
        };
        verify_other_decision(&self.challenge, self.impact, &reply.body)
            .ok_or(OtherRemovalError::Uncertain)
    }
}

fn verify_other_decision(
    challenge: &RemovalChallenge,
    impact: RemovalImpact,
    body: &[u8],
) -> Option<VerifiedOtherRemoval> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Entry {
        roster: String,
        device_id: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reply {
        removal: Object<RemovalView>,
        scope: RemovalScope,
        entries: Vec<Object<Entry>>,
    }
    let reply: Reply = read_object(body)?;
    let removal = reply.removal.0;
    if reply.scope != impact.scope
        || reply.entries.len() != impact.entries.len()
        || !reply.entries.iter().zip(&impact.entries).all(
            |(Object(entry), expected)| match expected {
                RemovalEntry::Machine(id) => entry.roster == "machine" && entry.device_id == *id,
                RemovalEntry::Rendezvous(id) => {
                    entry.roster == "rendezvous" && entry.device_id == *id
                }
            },
        )
        || !matches!(removal.state.as_str(), "retiring" | "removed")
        || removal.validate().is_err()
        || OperationContext::removal_view(&removal) != OperationContext::removal(challenge)
        || removal.target_approval_fingerprint != challenge.target_approval_fingerprint
    {
        return None;
    }
    Some(VerifiedOtherRemoval {
        removal,
        scope: reply.scope,
        entries: impact.entries,
    })
}

#[derive(Clone, Copy)]
enum RemovalPhase {
    Start,
    Challenge,
    Decision,
}

fn other_refusal(reply: RawReply, phase: RemovalPhase) -> OtherRemovalError {
    use OtherRemovalRefusal as Row;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Refusal {
        error: String,
        #[serde(default, deserialize_with = "refusal_wait")]
        retry_after_s: Option<u64>,
    }
    fn refusal_wait<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Option<u64>, D::Error> {
        u64::deserialize(d).map(Some)
    }

    let status = reply.status.as_u16();
    let envelope = read_object::<Refusal>(&reply.body).filter(|wire| {
        wire.retry_after_s.is_none()
            || matches!(
                (status, wire.error.as_str()),
                (429, "rate_limited") | (503, "approval_unavailable")
            )
    });
    let code = envelope
        .as_ref()
        .map_or("http_error", |wire| wire.error.as_str());
    let row = match (status, code) {
        (405, _) | (404, "removal_not_found") => Row::NotSupported,
        (409, "removal_changed") => Row::Changed,
        (404, "target_not_found") => Row::TargetNotFound,
        (409, "removal_self") => Row::RemovalSelf,
        (401, "machine_not_found") if matches!(phase, RemovalPhase::Start) => {
            Row::StartMachineNotFound
        }
        (401, "machine_revoked") if matches!(phase, RemovalPhase::Start) => {
            Row::StartMachineRevoked
        }
        (401, "machine_revoked") => Row::MachineRevoked,
        (403, "step_up_required") | (409, "attestation_expired" | "challenge_expired") => {
            Row::ConfirmationInvalid
        }
        (409, "attestation_spent" | "challenge_spent") => Row::ConfirmationSpent,
        _ => Row::General,
    };
    let service_unavailable = matches!(
        (status, code),
        (503, "approval_unavailable" | "account_check_unavailable")
    );
    if matches!(phase, RemovalPhase::Decision)
        && !reply.status.is_client_error()
        && !service_unavailable
    {
        return OtherRemovalError::Uncertain;
    }
    let code = if status == 405 {
        "http_error"
    } else if row != Row::General || service_unavailable {
        code
    } else {
        // A familiar code at the wrong status must not borrow a removal row's
        // guidance. Unknown codes are never copied from the server to the terminal.
        match (status, code) {
            (401, "machine_not_found" | "signature_invalid" | "approver_removed")
            | (429, "rate_limited" | "challenge_limit") => code,
            (
                _,
                "machine_not_found"
                | "machine_revoked"
                | "signature_invalid"
                | "approver_removed"
                | "rate_limited"
                | "challenge_limit"
                | "approval_unavailable"
                | "account_check_unavailable"
                | "removal_not_found"
                | "removal_changed"
                | "target_not_found"
                | "removal_self"
                | "step_up_required"
                | "attestation_expired"
                | "challenge_expired"
                | "attestation_spent"
                | "challenge_spent"
                | "account_deleted"
                | "account_deletion_pending",
            ) => "http_error",
            (_, code)
                if reply.status.is_client_error()
                    && (crate::client::refusal_text(code).is_some()
                        || refusal_next_step(code).is_some()) =>
            {
                code
            }
            _ => "http_error",
        }
    };
    let wait = reply
        .retry_after
        .or_else(|| envelope.as_ref().and_then(|wire| wire.retry_after_s));
    refusal(row, reply.status, code, wait)
}

fn refusal(
    row: OtherRemovalRefusal,
    status: StatusCode,
    code: &str,
    wait: Option<u64>,
) -> OtherRemovalError {
    OtherRemovalError::Refused {
        row,
        error: ClientError::Api {
            status,
            code: code.into(),
            pause: wait.map(Pause),
        },
    }
}

fn request_failure(error: RemovalRequestError, decision: bool) -> OtherRemovalError {
    use OtherRemovalRefusal as Row;

    let error = match error {
        RemovalRequestError::Terminal(terminal) => return OtherRemovalError::Terminal(terminal),
        RemovalRequestError::Body {
            status: StatusCode::METHOD_NOT_ALLOWED,
            retry_after,
            ..
        } => {
            return refusal(
                Row::NotSupported,
                StatusCode::METHOD_NOT_ALLOWED,
                "http_error",
                retry_after,
            );
        }
        RemovalRequestError::Body { status, .. } if decision && !status.is_client_error() => {
            return OtherRemovalError::Uncertain;
        }
        RemovalRequestError::Body {
            status,
            retry_after,
            ..
        } if !status.is_success() => {
            return refusal(Row::General, status, "http_error", retry_after);
        }
        RemovalRequestError::Request(error)
        | RemovalRequestError::NoResponse(error)
        | RemovalRequestError::Body { error, .. } => error,
    };
    OtherRemovalError::Refused {
        row: Row::General,
        error,
    }
}

// Derived struct deserializers also accept positional arrays. Restrict wire
// objects to maps without collecting into Value, which would discard duplicates.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct MapOnly<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for MapOnly<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(MapOnly(std::marker::PhantomData))
    }
}

fn read_object<T: DeserializeOwned>(body: &[u8]) -> Option<T> {
    serde_json::from_slice::<Object<T>>(body)
        .ok()
        .map(|object| object.0)
}

#[cfg(test)]
mod other_removal_recording {
    use super::*;

    fn recording() -> Vec<Value> {
        serde_json::from_str(include_str!(
            "../tests/fixtures/removals-other-v1/replies.json"
        ))
        .unwrap()
    }

    #[test]
    fn signed_removal_replies_match_the_recorded_challenges() {
        let mut current: Option<(RemovalChallenge, ReplyMetadata)> = None;
        let mut counts = (0, 0, 0);
        for reply in recording() {
            let step = reply["step"].as_u64().unwrap();
            let body = reply["reply_bytes"].as_str().unwrap().as_bytes();
            let status = StatusCode::from_u16(reply["status"].as_u64().unwrap() as u16).unwrap();
            let phase = match reply["route"].as_str().unwrap() {
                "POST /v1/machine/removals/other/challenge" => RemovalPhase::Challenge,
                "POST /v1/machine/removals/other" => RemovalPhase::Decision,
                _ => continue,
            };
            if !status.is_success() {
                use OtherRemovalRefusal as Row;
                let expected = match step {
                    17 | 34 | 58 => Row::ConfirmationSpent,
                    53 | 57 => Row::ConfirmationInvalid,
                    54 => Row::RemovalSelf,
                    66 => Row::Changed,
                    70 => Row::NotSupported,
                    _ => panic!("unexpected recorded refusal at step {step}"),
                };
                let error = other_refusal(
                    RawReply {
                        status,
                        retry_after: None,
                        body: body.to_vec().into(),
                    },
                    phase,
                );
                assert!(
                    matches!(error, OtherRemovalError::Refused { row, .. } if row == expected),
                    "step {step}"
                );
                counts.0 += 1;
            } else if matches!(phase, RemovalPhase::Challenge) {
                let challenge: RemovalChallenge = read_object(body).unwrap();
                let transcript =
                    removal_transcript(&challenge, &challenge.actor_device_id).unwrap();
                assert!(transcript == challenge.transcript.as_bytes(), "step {step}");
                let mut headers = reqwest::header::HeaderMap::new();
                for (name, value) in reply["headers"].as_object().unwrap() {
                    headers.append(
                        reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                        value.as_str().unwrap().parse().unwrap(),
                    );
                }
                let metadata = ReplyMetadata::parse(&headers);
                assert!(
                    RemovalImpact::read(
                        metadata.clone(),
                        &challenge.target_device_id,
                        &challenge.actor_device_id
                    )
                    .is_ok(),
                    "step {step}"
                );
                current = Some((challenge, metadata));
                counts.1 += 1;
            } else {
                let (challenge, metadata) = current.as_ref().unwrap();
                let impact = RemovalImpact::read(
                    metadata.clone(),
                    &challenge.target_device_id,
                    &challenge.actor_device_id,
                )
                .unwrap();
                assert!(
                    verify_other_decision(challenge, impact, body).is_some(),
                    "step {step}"
                );
                counts.2 += 1;
            }
        }
        assert_eq!(counts, (8, 6, 7));
    }

    #[tokio::test]
    async fn a_confirmed_challenge_rechecks_both_deadlines_before_signing() {
        struct NoSignature;
        impl MachineSigner for NoSignature {
            fn public_key(&self) -> std::result::Result<String, Error> {
                panic!("a stale challenge must not use the signer");
            }
            fn sign(
                &self,
                _: &[u8],
            ) -> std::result::Result<crate::machine_signer::Signature, Error> {
                panic!("a stale challenge must not be signed");
            }
        }

        let recording = recording();
        let reply = recording.iter().find(|row| row["step"] == 13).unwrap();
        let challenge: RemovalChallenge =
            read_object(reply["reply_bytes"].as_str().unwrap().as_bytes()).unwrap();
        let principal = Principal {
            machine: Machine {
                account: challenge.account.clone(),
                key_id: Some(challenge.actor_device_id.clone()),
                public_key_hex: challenge.ed25519_pubkey_hex.clone(),
                label: String::new(),
                vault_key_id: None,
                enrollment_jti: None,
                signin_method: None,
            },
            jwt: "local.earlier.machine".to_owned().into(),
        };
        let client = AccountClient::new(crate::client::ACCOUNT_ORIGIN).unwrap();
        let own = &challenge.actor_device_id;
        let key = &challenge.target_device_id;
        let public = &challenge.ed25519_pubkey_hex;
        let entries = vec![RemovalEntry::Machine(key.clone())];
        let now = machine::now_ms();
        for (expires_at_ms, attestation_expires_at_s) in
            [(now - 1, now / 1000 + 300), (now + 60_000, now / 1000 - 1)]
        {
            let mut challenge = challenge.clone();
            challenge.expires_at_ms = expires_at_ms.to_string();
            let transcript = removal_transcript(&challenge, own).unwrap();
            challenge.transcript = String::from_utf8(transcript.clone()).unwrap();
            let challenged = ChallengedOtherRemoval {
                target: OtherRemoval {
                    client: &client,
                    principal: &principal,
                    actor_key_id: own,
                    key_id: key,
                    public_key: public,
                },
                start_impact: RemovalImpact {
                    scope: RemovalScope::Entry,
                    entries: entries.clone(),
                    last_approver: false,
                },
                impact: RemovalImpact {
                    scope: RemovalScope::Account,
                    entries: entries.clone(),
                    last_approver: false,
                },
                challenge,
                transcript,
                expires_at_ms,
                attestation_expires_at_s,
                bearer: "local.renewed.machine".to_owned().into(),
            };
            assert!(challenged.changed_impact().is_some());
            let result = challenged
                .decide(
                    &NoSignature,
                    OtherRemovalConfirmation::ConfirmedChangedImpact,
                )
                .await;
            assert!(matches!(result, Err(OtherRemovalError::Expired)));
        }
    }
}

impl RemovalAction {
    pub fn word(self) -> &'static str {
        match self {
            Self::Authorize => "authorize",
            Self::Cancel => "cancel",
        }
    }
}

/// The pending computer's own side of the ceremony, authenticated by the enrollment
/// token and proved with the enrolling key.
pub struct Enrollment {
    pub account: String,
    pub enrollment_id: String,
    pub device_id: String,
    pub ed25519_pubkey_hex: String,
    /// Where a refreshed token must be written back.
    pub state_path: std::path::PathBuf,
    pub state: crate::enrollment_state::Pending,
    signin_method: Option<String>,
}

impl Enrollment {
    pub fn from_stored(
        state: crate::enrollment_state::Pending,
        state_path: std::path::PathBuf,
    ) -> Self {
        Self {
            account: state.account.clone(),
            enrollment_id: state.device_id.clone(),
            device_id: state.device_id.clone(),
            ed25519_pubkey_hex: state.ed25519_pubkey_hex.clone(),
            state_path,
            state,
            signin_method: None,
        }
    }

    pub(crate) fn for_machine(mut self, machine: &Machine) -> Self {
        self.signin_method.clone_from(&machine.signin_method);
        self
    }

    pub(crate) fn matches_view(&self, view: &EnrollmentView) -> bool {
        self.state.matches_view(view)
            && self
                .signin_method
                .as_deref()
                .is_none_or(|method| method == view.signin_method)
    }

    pub(crate) fn remember_target(&mut self, view: &EnrollmentView) {
        self.state
            .target_machine_key_id
            .get_or_insert_with(|| crate::enrollment_state::view_machine_key_id(view).into());
    }

    async fn get_status(&self, client: &AccountClient) -> Result<EnrollmentStatus> {
        self.state.check_origin(client)?;
        let status: EnrollmentStatus = client
            .machine_request(
                Method::GET,
                &format!("/v1/machine/enrollments/{}", self.enrollment_id),
                None,
                Some(&self.state.enrollment_token),
                None,
            )
            .await?;
        if !self.matches_view(&status.enrollment) {
            return Err(ApprovalError::Invalid);
        }
        Ok(status)
    }

    /// Reads the enrollment's current view. A status read is the only request that
    /// reports a cancelled request as a normal view.
    pub async fn status(&self, client: &AccountClient) -> Result<EnrollmentStatus> {
        self.get_status(client).await
    }

    async fn possession(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
        purpose: &str,
    ) -> Result<SignedPossession> {
        self.state.check_origin(client)?;
        let challenge: PossessionChallenge = client
            .machine_request(
                Method::POST,
                &format!(
                    "/v1/machine/enrollments/{}/proof/challenge",
                    self.enrollment_id
                ),
                Some(&json!({"purpose": purpose})),
                Some(&self.state.enrollment_token),
                None,
            )
            .await?;
        let target_ed25519 = challenge
            .target_ed25519_hex()
            .ok_or(ApprovalError::Invalid)?;
        if challenge.purpose != purpose
            || challenge.account != self.account
            || challenge.enrollment_id != self.enrollment_id
            || target_ed25519 != self.ed25519_pubkey_hex
            || challenge.target_approval_fingerprint != self.state.approval_fingerprint
        {
            return Err(ApprovalError::Invalid);
        }
        // The end of the challenge isn't compared with this computer's clock, which can be wrong.
        // The service refuses an old one itself.
        let target_machine_key_id = match (&self.state.pair, &challenge.machine) {
            (None, None) if challenge.target_roster == "machine" => &challenge.target_device_id,
            (Some(pair), Some(machine))
                if challenge.target_roster == "pair"
                    && challenge.target_device_id == pair.x25519_pubkey_hex
                    && challenge.x25519_pubkey_hex.as_deref()
                        == Some(pair.x25519_pubkey_hex.as_str())
                    && challenge.ed25519_pubkey_hex == pair.ed25519_pubkey_hex =>
            {
                &machine.key_id
            }
            _ => return Err(ApprovalError::Invalid),
        };
        if self
            .state
            .target_machine_key_id
            .as_ref()
            .is_some_and(|id| id != target_machine_key_id)
        {
            return Err(ApprovalError::Invalid);
        }
        let bytes = possession_transcript(&challenge, &self.ed25519_pubkey_hex)?;
        let signature = signer.sign(&bytes)?;
        if signature.public_key_hex != self.ed25519_pubkey_hex {
            return Err(Error::Vault.into());
        }
        Ok(SignedPossession {
            challenge_id: challenge.challenge_id,
            signature_hex: signature.signature_hex,
            target_machine_key_id: target_machine_key_id.clone(),
        })
    }

    /// Refreshes the enrollment token, before it expires, with a proof made by the enrolling key. The
    /// refreshed token is stored owner-only in place of the old one.
    pub async fn refresh(
        &mut self,
        client: &AccountClient,
        signer: &impl MachineSigner,
    ) -> Result<()> {
        let signed = self.possession(client, signer, "refresh").await?;
        let reply: RefreshReply = client
            .machine_request(
                Method::POST,
                &format!("/v1/machine/enrollments/{}/refresh", self.enrollment_id),
                Some(
                    &json!({"challenge_id": signed.challenge_id, "sig_hex": signed.signature_hex}),
                ),
                Some(&self.state.enrollment_token),
                None,
            )
            .await?;
        let (token, expires) = reply.parsed();
        self.state.enrollment_token = token;
        self.state.token_expires_at_ms = expires;
        self.state = crate::enrollment_state::save_loaded(&self.state_path, &self.state)?;
        Ok(())
    }

    /// Collects the installed credential once the enrollment is active. Returns the
    /// machine key id the account assigned.
    ///
    /// A pair saves right before the send that it asks for its key, because the account can give
    /// the key out although its answer gets lost. Nothing before that send can do so. If this was
    /// the first time, a clear refusal takes the mark back.
    pub async fn collect(
        &mut self,
        client: &AccountClient,
        signer: &impl MachineSigner,
    ) -> Result<String> {
        let signed = self.possession(client, signer, "collect").await?;
        let first = self
            .state
            .pair
            .as_ref()
            .is_some_and(|pair| !pair.collect_sent);
        if first {
            self.mark_collect_sent(true)?;
        }
        let reply = client
            .machine_raw(
                Method::POST,
                &format!("/v1/machine/enrollments/{}/collect", self.enrollment_id),
                Some(
                    &json!({"challenge_id": signed.challenge_id, "sig_hex": signed.signature_hex}),
                ),
                Some(&self.state.enrollment_token),
                None,
            )
            .await;
        if first && matches!(reply, Err(ClientError::Terminal(_))) {
            self.mark_collect_sent(false)?;
        }
        let reply = reply?;
        if let Some((status, code, retry_after)) = reply.refusal() {
            let not_yet =
                status == reqwest::StatusCode::SERVICE_UNAVAILABLE && code == "activation_pending";
            // A proof that was used already says that the question arrived once before.
            if first && (not_yet || (status.is_client_error() && code != "challenge_spent")) {
                self.mark_collect_sent(false)?;
            }
            if not_yet {
                return Err(ApprovalError::ActivationPending(
                    retry_after.unwrap_or(RETRY_SECONDS),
                ));
            }
            return Err(ClientError::Api {
                status,
                code,
                pause: retry_after.map(Pause),
            }
            .into());
        }
        let reply: Collected =
            serde_json::from_slice(&reply.body).map_err(|_| ApprovalError::Invalid)?;
        if reply.status != "active" {
            return Err(ApprovalError::Invalid);
        }
        if reply.enrollment_id != self.enrollment_id || reply.key_id != signed.target_machine_key_id
        {
            return Err(ApprovalError::Invalid);
        }
        validate_ulid("key_id", &reply.key_id).map_err(TranscriptError::from)?;
        Ok(reply.key_id)
    }

    fn mark_collect_sent(&mut self, sent: bool) -> Result<()> {
        let mut marked = self.state.clone();
        if let Some(pair) = marked.pair.as_mut() {
            pair.collect_sent = sent;
        }
        self.state = crate::enrollment_state::save_loaded(&self.state_path, &marked)?;
        Ok(())
    }

    /// Withdraws the request with a proof made by the enrolling key. Cancellation is final.
    pub async fn cancel(
        &self,
        client: &AccountClient,
        signer: &impl MachineSigner,
    ) -> Result<EnrollmentView> {
        let signed = self.possession(client, signer, "withdraw").await?;
        let reply: EnrollmentReply = client
            .machine_request(
                Method::POST,
                &format!("/v1/machine/enrollments/{}/cancel", self.enrollment_id),
                Some(
                    &json!({"challenge_id": signed.challenge_id, "sig_hex": signed.signature_hex}),
                ),
                Some(&self.state.enrollment_token),
                None,
            )
            .await?;
        if !self.matches_view(&reply.enrollment)
            || reply.enrollment.state != "cancelled"
            || crate::enrollment_state::view_machine_key_id(&reply.enrollment)
                != signed.target_machine_key_id
        {
            return Err(ApprovalError::Invalid);
        }
        Ok(reply.enrollment)
    }
}

/// A possession challenge's id and the one signature it produced, so collection,
/// refresh and withdrawal never keep a bare signature around.
pub struct SignedPossession {
    pub challenge_id: String,
    pub signature_hex: String,
    target_machine_key_id: String,
}

/// `POST /v1/machine/enrollments/:id/collect` success (section 14).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Collected {
    status: String,
    enrollment_id: String,
    key_id: String,
    #[serde(rename = "created_at_ms", deserialize_with = "legacy_ms")]
    _created_at_ms: u64,
}

/// A legacy machine-route timestamp: the one place section 14 keeps a JSON number.
pub fn legacy_ms<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<u64, D::Error> {
    let value = u64::deserialize(d)?;
    if value <= crate::device_scalar::MAX_INTEGER {
        Ok(value)
    } else {
        Err(serde::de::Error::custom("timestamp out of range"))
    }
}

/// The token of a pending `POST /v1/machine/keys` or recovery reply, decoded once and
/// handed straight to the owner-only enrollment store.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingKeyReply {
    pub enrollment: EnrollmentView,
    #[serde(
        rename = "enrollment_token",
        deserialize_with = "crate::client::secret"
    )]
    pub token: zeroize::Zeroizing<String>,
    #[serde(deserialize_with = "small_integer")]
    pub retry_after_s: u64,
}

impl std::fmt::Debug for PendingKeyReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingKeyReply")
            .field("enrollment", &self.enrollment)
            .field("token", &"[redacted]")
            .field("retry_after_s", &self.retry_after_s)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveKeyReply {
    /// Present only in the enforced approval mode. When an account does not enforce device
    /// approval, the account service commits the key and answers without an enrollment,
    /// so this client stores none rather than inventing one.
    pub enrollment_id: Option<String>,
    pub key_id: String,
    #[serde(deserialize_with = "legacy_ms")]
    pub created_at_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelledKeyReply {
    pub enrollment: EnrollmentView,
}

/// The `POST /v1/machine/keys` result union: pending, active, or a cancelled replay.
/// The `status` value selects the reply type, and each type rejects fields not
/// defined for it. An account that does not enforce device approval answers an active
/// result with no `status` at all, only `{key_id, created_at_ms}`, so that shape is
/// accepted as active too.
#[derive(Debug)]
pub enum KeyResult {
    Pending(Box<PendingKeyReply>),
    Active(ActiveKeyReply),
    Cancelled(Box<CancelledKeyReply>),
}

impl KeyResult {
    pub fn decode(mut value: Value) -> Result<Self> {
        let object = value.as_object_mut().ok_or(ApprovalError::Invalid)?;
        let status = match object.remove("status") {
            Some(status) => status.as_str().map(str::to_owned),
            // With no status member the reply is read as an active result, whose closed
            // shape then has to match exactly.
            None => Some("active".to_owned()),
        }
        .ok_or(ApprovalError::Invalid)?;
        let mut reply = match status.as_str() {
            "pending" => Self::Pending(Box::new(
                serde_json::from_value(value).map_err(|_| ApprovalError::Invalid)?,
            )),
            "active" => {
                Self::Active(serde_json::from_value(value).map_err(|_| ApprovalError::Invalid)?)
            }
            "cancelled" => Self::Cancelled(Box::new(
                serde_json::from_value(value).map_err(|_| ApprovalError::Invalid)?,
            )),
            _ => return Err(ApprovalError::Invalid),
        };
        match &mut reply {
            Self::Pending(pending) => pending
                .enrollment
                .validate()
                .map_err(|_| ApprovalError::Invalid)?,
            Self::Active(active) => {
                validate_ulid("key_id", &active.key_id).map_err(TranscriptError::from)?;
                if let Some(enrollment_id) = &active.enrollment_id {
                    validate_ulid("enrollment_id", enrollment_id).map_err(TranscriptError::from)?;
                }
            }
            Self::Cancelled(cancelled) => cancelled
                .enrollment
                .validate()
                .map_err(|_| ApprovalError::Invalid)?,
        }
        Ok(reply)
    }
}
