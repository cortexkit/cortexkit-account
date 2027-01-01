//! Webhook relay wire replies are decoded only here. Unknown fields remain compatible;
//! required fields must be present and correctly typed before any side effects.

use reqwest::{Method, StatusCode};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};

use crate::{
    client::{wait_in_body, AccountClient, Pause, RawReply},
    relay::{Error, Source},
    relay_secret::Secret,
};

/// Remote text must remain diagnostic data, not terminal instructions or extra lines.
pub(crate) fn display_text(text: &str) -> String {
    crate::display::text(text, 128)
}

#[derive(Clone, Debug, Serialize)]
pub struct Timestamp(String);

impl Timestamp {
    pub fn millis(&self) -> u64 {
        parse_timestamp(&self.0).expect("validated timestamp")
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        parse_timestamp(&text).ok_or_else(|| serde::de::Error::custom("invalid UTC timestamp"))?;
        Ok(Self(text))
    }
}

// Relay timestamps have a fixed UTC millisecond representation. Validate calendar
// dates as well as punctuation rather than interpreting malformed dates as expiry.
fn parse_timestamp(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() != 24
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'.'
        || b[23] != b'Z'
    {
        return None;
    }
    let number = |start: usize, end: usize| -> Option<u64> {
        b[start..end].iter().try_fold(0, |n, byte| {
            byte.is_ascii_digit()
                .then(|| n * 10 + u64::from(byte - b'0'))
        })
    };
    let year = number(0, 4)?;
    let month = number(5, 7)?;
    let day = number(8, 10)?;
    let hour = number(11, 13)?;
    let minute = number(14, 16)?;
    let second = number(17, 19)?;
    let ms = number(20, 23)?;
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let leap = |y: u64| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let lengths = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > lengths[month as usize - 1] {
        return None;
    }
    let days: u64 = (1970..year)
        .map(|y| if leap(y) { 366 } else { 365 })
        .sum::<u64>()
        + lengths[..month as usize - 1].iter().sum::<u64>()
        + day
        - 1;
    Some((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000 + ms)
}

fn required_nullable<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d)
}

#[derive(Deserialize)]
pub(crate) struct RemoteStatus<C = Vec<Credential>> {
    pub source: String,
    pub credentials: C,
    pub installations: Vec<Installation>,
    pub consumer: Consumer,
    #[serde(default)]
    pub disconnected: bool,
}

#[derive(Deserialize)]
pub(crate) struct Credential {
    pub id: String,
    #[serde(deserialize_with = "required_nullable")]
    pub parent_key_id: Option<String>,
    #[serde(deserialize_with = "required_nullable")]
    pub request_id: Option<String>,
    #[serde(rename = "created_at")]
    pub _created_at: Timestamp,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Installation {
    pub installation_id: u64,
    pub account_login: String,
    pub repository_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_gen: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Consumer {
    pub connected: bool,
    #[serde(deserialize_with = "required_nullable")]
    pub connected_at: Option<Timestamp>,
    #[serde(deserialize_with = "required_nullable")]
    pub last_close: Option<LastClose>,
}

impl Consumer {
    pub(crate) fn sanitized(mut self) -> Self {
        if let Some(close) = &mut self.last_close {
            close.reason = match close.code {
                1000 => "client closed",
                1001 => "The consumer disconnected.",
                1008 => "The relay refused the consumer connection.",
                1011 => "The relay encountered an internal error.",
                4000 => "Consumer offline",
                _ => "The consumer connection closed.",
            }
            .into();
        }
        self
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LastClose {
    pub code: u16,
    pub reason: String,
    pub at: Timestamp,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Attempt {
    pub attempt_id: String,
    #[serde(deserialize_with = "crate::client::secret")]
    pub authorize_url: zeroize::Zeroizing<String>,
    pub expires_at: Timestamp,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AttemptState {
    Pending,
    Connected,
    Refused,
    Expired,
}

#[derive(Deserialize)]
pub(crate) struct AttemptResult {
    pub attempt_id: String,
    pub state: AttemptState,
    pub expires_at: Timestamp,
    #[serde(deserialize_with = "required_nullable")]
    pub reason: Option<String>,
    #[serde(deserialize_with = "required_nullable")]
    #[serde(rename = "message")]
    pub _message: Option<String>,
    /// Every installation one connect linked, ordered by installation id. The relay
    /// fills it only when the attempt is `connected`; it is empty in every other state.
    pub installations: Vec<Installation>,
}

impl AttemptResult {
    /// The linked installations of a connected attempt. A connected reply must name at
    /// least one installation, each with a non-zero id and a login; any other state must
    /// name none. A reply that breaks either rule is refused, not partly trusted.
    pub(crate) fn checked_installations(&self) -> Option<Vec<Installation>> {
        let connected = self.state == AttemptState::Connected;
        if connected == self.installations.is_empty() {
            return None;
        }
        let valid = self
            .installations
            .iter()
            .all(|i| i.installation_id != 0 && !i.account_login.is_empty());
        valid.then(|| self.installations.clone())
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct Mint {
    pub id: String,
    pub credential: Secret,
}

#[derive(Deserialize)]
struct Refusal {
    reason: Option<String>,
    error: Option<String>,
    #[serde(rename = "message")]
    _message: Option<String>,
}

pub(crate) async fn request<T: DeserializeOwned>(
    client: &AccountClient,
    jwt: &Secret,
    method: Method,
    path: &str,
) -> Result<Option<T>, Error> {
    let reply = relay_reply(client, jwt, method, path).await?;
    decode(&reply, Missing::Refusal)
}

async fn relay_reply(
    client: &AccountClient,
    jwt: &Secret,
    method: Method,
    path: &str,
) -> Result<RawReply, Error> {
    client
        .relay_request(method, path, jwt.0.as_str())
        .await
        .map_err(|_| Error::Transport)
}

pub(crate) async fn attempt(
    client: &AccountClient,
    jwt: &Secret,
    path: &str,
) -> Result<Option<(AttemptResult, Option<u64>)>, Error> {
    let reply = relay_reply(client, jwt, Method::GET, path).await?;
    let attempt = decode(&reply, Missing::Attempt)?;
    Ok(attempt.map(|result| (result, retry_after(&reply))))
}

pub(crate) async fn status(
    client: &AccountClient,
    jwt: &Secret,
    path: &str,
    source: Source,
) -> Result<RemoteStatus, Error> {
    match source {
        Source::Github => request(client, jwt, Method::GET, path)
            .await?
            .ok_or(Error::InvalidResponse),
        Source::GithubApps => {
            // Older relays omitted credentials for this source. Absence is not an
            // empty inventory: we cannot reconcile a pending mint without it.
            let status: RemoteStatus<Option<Vec<Credential>>> =
                request(client, jwt, Method::GET, path)
                    .await?
                    .ok_or(Error::InvalidResponse)?;
            Ok(RemoteStatus {
                source: status.source,
                credentials: status.credentials.ok_or(Error::MissingCredentials)?,
                installations: status.installations,
                consumer: status.consumer,
                disconnected: status.disconnected,
            })
        }
    }
}

/// A missing route is the only signal that the relay predates the account-wide switch.
pub(crate) async fn switch(
    client: &AccountClient,
    jwt: &Secret,
    path: &str,
    disconnected: bool,
) -> Result<bool, Error> {
    #[derive(Deserialize)]
    struct Switch {
        disconnected: bool,
    }

    let reply = relay_reply(client, jwt, Method::POST, path).await?;
    let result: Option<Switch> = decode(&reply, Missing::Switch)?;
    match result {
        Some(result) if result.disconnected == disconnected => Ok(true),
        None => Ok(false),
        _ => Err(Error::InvalidResponse),
    }
}

pub(crate) async fn mint(
    client: &AccountClient,
    jwt: &Secret,
    path: &str,
    body: &impl Serialize,
) -> Result<Mint, Error> {
    let reply = client
        .bearer_post_raw(path, body, &jwt.0)
        .await
        .map_err(|error| match error {
            crate::client::ClientError::Terminal(terminal) => terminal.into(),
            _ => Error::Transport,
        })?;
    decode(&reply, Missing::Refusal)?.ok_or(Error::InvalidResponse)
}

enum Missing {
    Refusal,
    Attempt,
    Revocation,
    Switch,
}

fn decode<T: DeserializeOwned>(reply: &RawReply, missing: Missing) -> Result<Option<T>, Error> {
    let status = reply.status;
    let bytes = &reply.body;
    if status.is_success() {
        return serde_json::from_slice(bytes)
            .map(Some)
            .map_err(|_| Error::InvalidResponse);
    }
    if let Some(terminal) = crate::deletion::terminal_reply(status, bytes) {
        return Err(terminal.into());
    }
    if status == StatusCode::UNAUTHORIZED {
        return Err(Error::Unauthorized);
    }
    if status == StatusCode::NOT_FOUND && matches!(missing, Missing::Switch) {
        return Ok(None);
    }
    let refusal: Refusal = serde_json::from_slice(bytes).map_err(|_| Error::InvalidResponse)?;
    let reason = match (refusal.reason, refusal.error) {
        (Some(reason), None) | (None, Some(reason)) => reason,
        _ => return Err(Error::InvalidResponse),
    };
    if status == StatusCode::NOT_FOUND
        && matches!(
            (missing, reason.as_str()),
            (Missing::Attempt, "attempt_not_found")
                | (
                    Missing::Revocation,
                    "not_found" | "credential_not_found" | "installation_not_found"
                )
        )
    {
        return Ok(None);
    }
    let (reason, message) = refusal_message(&reason, retry_after(reply));
    let reason = reason.into();
    if status == StatusCode::SERVICE_UNAVAILABLE {
        Err(Error::Retryable { reason, message })
    } else {
        Err(Error::Refused { reason, message })
    }
}

fn retry_after(reply: &RawReply) -> Option<u64> {
    reply.retry_after.or_else(|| wait_in_body(&reply.body))
}

pub(crate) fn refusal_message(reason: &str, wait: Option<u64>) -> (&'static str, String) {
    let (reason, message) = refusal_text(reason);
    let message = match wait {
        Some(seconds) => format!("{message} {}", Pause(seconds)),
        None if matches!(
            reason,
            "github_unavailable"
                | "binding_pending"
                | "exchange_disabled"
                | "relay_security_unavailable"
                | "account_unavailable"
                | "account_status_unavailable"
                | "consent_unavailable"
        ) =>
        {
            format!("{message} Try again later.")
        }
        None => message.to_owned(),
    };
    (reason, message)
}

pub(crate) fn refusal_text(reason: &str) -> (&'static str, &'static str) {
    match reason {
        "github_not_linked" => ("github_not_linked", "Link GitHub to your CortexKit account first, then try again."),
        "github_unavailable" => ("github_unavailable", "GitHub is temporarily unavailable."),
        "binding_pending" => ("binding_pending", "The connection is still being confirmed."),
        "exchange_disabled" => ("exchange_disabled", "Credential issuance is disabled. No new login is needed."),
        "relay_security_unavailable" => ("relay_security_unavailable", "The relay security service is unavailable. No new login is needed."),
        "unknown_source" => ("unknown_source", "This relay source is not supported yet."),
        "credential_limit" => ("credential_limit", "Your account has reached the relay credential limit for this source. ck account will not revoke credentials it did not create."),
        "source_disconnected" => ("source_disconnected", "This relay source was disconnected. Run connect again to switch it on."),
        "account_inactive" => ("account_inactive", "Your CortexKit account is inactive."),
        "account_unavailable" => ("account_unavailable", "The account service is temporarily unavailable."),
        "account_status_unavailable" => ("account_status_unavailable", "The account service is temporarily unavailable."),
        "consent_unavailable" => ("consent_unavailable", "The account service is temporarily unavailable."),
        "credential_configuration" => ("credential_configuration", "The webhook relay is not configured correctly. Please contact support."),
        "attempt_not_found" => ("attempt_not_found", "The GitHub connection attempt was not found."),
        "expired" => ("expired", "The GitHub authorization expired."),
        "declined" => ("declined", "You cancelled the connection in the browser."),
        "installation_not_authorized" => ("installation_not_authorized", "Your GitHub account can't manage this GitHub organization. Ask one of its owners to connect it."),
        _ => ("relay_refused", "The webhook relay could not complete this operation."),
    }
}

pub(crate) enum Revocation {
    Revoked,
    NotFound,
}

pub(crate) async fn revoke(
    client: &AccountClient,
    jwt: &Secret,
    path: &str,
) -> Result<Revocation, Error> {
    // Not-found can hide a different machine's child. Let the caller confirm
    // absence or ownership using its status snapshot and journaled parentage.
    let reply = relay_reply(client, jwt, Method::DELETE, path).await?;
    match decode::<RevokeReply>(&reply, Missing::Revocation)? {
        Some(reply) if reply.revoked => Ok(Revocation::Revoked),
        None => Ok(Revocation::NotFound),
        _ => Err(Error::InvalidResponse),
    }
}

#[derive(Deserialize)]
struct RevokeReply {
    revoked: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector_body(name: &str) -> String {
        let fixture = match name {
            "connect" => include_str!("../tests/fixtures/webhook-relay/connect.jsonl"),
            "attempt-pending" => {
                include_str!("../tests/fixtures/webhook-relay/attempt-pending.jsonl")
            }
            "attempt-connected" => {
                include_str!("../tests/fixtures/webhook-relay/attempt-connected.jsonl")
            }
            "attempt-refused" => {
                include_str!("../tests/fixtures/webhook-relay/attempt-refused.jsonl")
            }
            "attempt-expired" => {
                include_str!("../tests/fixtures/webhook-relay/attempt-expired.jsonl")
            }
            "status" => include_str!("../tests/fixtures/webhook-relay/status.jsonl"),
            _ => panic!("unexpected relay vector {name}"),
        };
        let vector: serde_json::Value = serde_json::from_str(fixture).unwrap();
        vector["body"].as_str().unwrap().to_owned()
    }

    fn attempt_with(state: &str, installations: serde_json::Value) -> AttemptResult {
        serde_json::from_value(serde_json::json!({
            "attempt_id": "a", "state": state, "expires_at": "2030-10-08T09:15:00.000Z",
            "reason": null, "message": null, "installations": installations
        }))
        .unwrap()
    }

    #[test]
    fn connected_attempt_must_name_valid_installations_and_others_none() {
        let two = serde_json::json!([
            {"installation_id": 1, "account_login": "example-org", "repository_count": 36},
            {"installation_id": 2, "account_login": "example-user", "repository_count": 3}
        ]);
        let linked = attempt_with("connected", two.clone())
            .checked_installations()
            .unwrap();
        assert_eq!(linked.len(), 2);
        assert!(attempt_with("connected", serde_json::json!([]))
            .checked_installations()
            .is_none());
        assert!(attempt_with("pending", two)
            .checked_installations()
            .is_none());
        for bad in [
            serde_json::json!([{"installation_id": 0, "account_login": "x", "repository_count": 1}]),
            serde_json::json!([{"installation_id": 5, "account_login": "", "repository_count": 1}]),
        ] {
            assert!(attempt_with("connected", bad)
                .checked_installations()
                .is_none());
        }
    }

    #[test]
    fn recorded_http_reply_vectors_match_relay_wire_types() {
        let created: Attempt = serde_json::from_str(&vector_body("connect")).unwrap();
        assert_eq!(created.attempt_id, "BwcHBwcHBwcHBwcHBwcHBw");
        assert!(created.authorize_url.starts_with(
            "https://github.com/login/oauth/authorize?client_id=test-app-id\
                 &redirect_uri=https%3A%2F%2Fhooks.cortexkit.io%2Fv1%2Fgithub%2Fsetup&state="
        ));
        assert_eq!(created.expires_at.millis(), 1_917_681_300_000);

        let pending: AttemptResult = serde_json::from_str(&vector_body("attempt-pending")).unwrap();
        assert_eq!(pending.attempt_id, created.attempt_id);
        assert!(matches!(pending.state, AttemptState::Pending));
        assert_eq!(pending.expires_at.millis(), created.expires_at.millis());
        assert!(pending.reason.is_none());
        assert!(pending._message.is_none());
        assert!(pending.installations.is_empty());
        assert_eq!(pending.checked_installations().map(|i| i.len()), Some(0));

        let connected: AttemptResult =
            serde_json::from_str(&vector_body("attempt-connected")).unwrap();
        assert_eq!(connected.attempt_id, created.attempt_id);
        assert!(matches!(connected.state, AttemptState::Connected));
        assert_eq!(connected.expires_at.millis(), created.expires_at.millis());
        assert!(connected.reason.is_none());
        assert!(connected._message.is_none());
        let linked = connected.checked_installations().unwrap();
        assert!(!linked.is_empty());
        assert_eq!(linked[0].installation_id, 42);
        assert_eq!(linked[0].account_login, "test-owner");
        assert_eq!(linked[0].repository_count, 2);
        assert!(linked
            .windows(2)
            .all(|w| w[0].installation_id < w[1].installation_id));

        let refused: AttemptResult = serde_json::from_str(&vector_body("attempt-refused")).unwrap();
        assert!(matches!(refused.state, AttemptState::Refused));
        assert_eq!(refused.attempt_id, "<attempt_id>");
        assert_eq!(refused.expires_at.millis(), 1_917_681_300_000);
        assert_eq!(refused.reason.as_deref(), Some("github_unavailable"));
        assert_eq!(
            refused._message.as_deref(),
            Some("GitHub is temporarily unavailable. Try again in a minute.")
        );
        assert!(refused.installations.is_empty());

        let expired: AttemptResult = serde_json::from_str(&vector_body("attempt-expired")).unwrap();
        assert!(matches!(expired.state, AttemptState::Expired));
        assert_eq!(expired.attempt_id, "<attempt_id>");
        assert!(expired.reason.is_none());
        assert!(expired._message.is_none());
        assert_eq!(expired.expires_at.millis(), created.expires_at.millis());
        assert!(expired.installations.is_empty());

        let status: RemoteStatus = serde_json::from_str(&vector_body("status")).unwrap();
        assert_eq!(status.source, "github");
        let ids: Vec<_> = status.credentials.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "<credential_id>",
                "<other_credential_id>",
                "<legacy_credential_id>"
            ]
        );
        assert_eq!(
            status.credentials[0]._created_at.millis(),
            1_917_680_399_998
        );
        assert_eq!(
            status.credentials[0].parent_key_id.as_deref(),
            Some("01K7AZ6Q3V8N9M2P4R00000002")
        );
        assert_eq!(
            status.credentials[0].request_id.as_deref(),
            Some("01K7AZ6Q3V8N9M2P4R00000011")
        );
        assert_eq!(
            status.credentials[1].parent_key_id.as_deref(),
            Some("01K7AZ6Q3V8N9M2P4R00000003")
        );
        assert_eq!(
            status.credentials[1].request_id.as_deref(),
            Some("01K7AZ6Q3V8N9M2P4R00000012")
        );
        assert!(status.credentials[2].parent_key_id.is_none());
        assert!(status.credentials[2].request_id.is_none());
        assert_eq!(status.installations.len(), 1);
        assert_eq!(status.installations[0].installation_id, 42);
        assert_eq!(status.installations[0].account_login, "test-owner");
        assert_eq!(status.installations[0].repository_count, 2);
        assert!(!status.consumer.connected);
        assert!(status.consumer.connected_at.is_none());
        let close = status.consumer.last_close.unwrap();
        assert_eq!(close.code, 1000);
        assert_eq!(close.reason, "client closed");
        assert_eq!(close.at.millis(), 1_917_680_400_000);
    }

    #[test]
    fn status_decoding_fails_closed_and_accepts_unknown_fields() {
        let complete = r#"{"source":"github","credentials":[],"installations":[],"consumer":{"connected":false,"connected_at":null,"last_close":null},"future":true}"#;
        assert!(serde_json::from_str::<RemoteStatus>(complete).is_ok());
        for bad in [
            r#"{"source":"github","credentials":[],"installations":[],"consumer":{"connected":false,"last_close":null}}"#,
            r#"{"source":"github","credentials":[],"installations":[],"consumer":{"connected":"false","connected_at":null,"last_close":null}}"#,
            r#"{"source":"github","credentials":[],"installations":[{"installation_id":"1","account_login":"org","repository_count":1}],"consumer":{"connected":false,"connected_at":null,"last_close":null}}"#,
        ] {
            assert!(serde_json::from_str::<RemoteStatus>(bad).is_err());
        }
        let mut status: serde_json::Value = serde_json::from_str(&vector_body("status")).unwrap();
        status["credentials"][0]["future"] = serde_json::json!(true);
        assert!(serde_json::from_value::<RemoteStatus>(status.clone()).is_ok());
        for field in ["parent_key_id", "request_id"] {
            let mut nullable = status.clone();
            nullable["credentials"][0][field] = serde_json::Value::Null;
            assert!(serde_json::from_value::<RemoteStatus>(nullable).is_ok());
            let mut missing = status.clone();
            missing["credentials"][0]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(
                serde_json::from_value::<RemoteStatus>(missing).is_err(),
                "missing {field}"
            );
            for invalid in [
                serde_json::json!(7),
                serde_json::json!(true),
                serde_json::json!([]),
                serde_json::json!({}),
            ] {
                let mut bad = status.clone();
                bad["credentials"][0][field] = invalid;
                assert!(
                    serde_json::from_value::<RemoteStatus>(bad).is_err(),
                    "invalid {field}"
                );
            }
        }
    }

    #[test]
    fn installation_not_authorized_has_specific_refusal_text_and_unknown_stays_generic() {
        assert_eq!(
            refusal_text("installation_not_authorized"),
            (
                "installation_not_authorized",
                "Your GitHub account can't manage this GitHub organization. Ask one of its owners to connect it."
            )
        );
        assert_eq!(
            refusal_text("declined"),
            ("declined", "You cancelled the connection in the browser.")
        );
        assert_eq!(
            refusal_text("access_denied"),
            (
                "relay_refused",
                "The webhook relay could not complete this operation."
            )
        );
    }

    #[test]
    fn timestamp_validates_calendar_and_milliseconds() {
        assert_eq!(parse_timestamp("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(
            parse_timestamp("2024-03-01T00:00:00.123Z"),
            Some(1709251200123)
        );
        for bad in [
            "2023-02-29T00:00:00.000Z",
            "2024-01-01T24:00:00.000Z",
            "2024-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_timestamp(bad), None);
        }
    }
}
