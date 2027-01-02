use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cortexkit_tls::Fault;
use std::time::Duration;

use reqwest::{
    header::{HeaderMap, HeaderValue},
    StatusCode, Url,
};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    connected_devices::DeviceCopy,
    deletion::{self, TerminalRefusal},
    device_scalar::{validate_hex32, validate_ulid},
};

pub const ACCOUNT_ORIGIN: &str = "https://account.cortexkit.io";
pub const RELAY_ORIGIN: &str = "https://hooks.cortexkit.io";

#[cfg(feature = "test-seam")]
pub(crate) fn is_loopback(url: &Url) -> bool {
    url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    })
}

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// The account service caps the sealed sign-in context at 4096 bytes, so a longer value
/// cannot be one it issued and is refused rather than carried around.
const MAX_SIGNIN_CONTEXT_LEN: usize = 4096;

/// The process's TLS provider, set up by the first client. Nothing else in this crate
/// needs one, and reqwest needs it even for a loopback HTTP URL.
fn tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::CryptoProvider;
    if CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
    CryptoProvider::get_default()
        .expect("a provider was just installed")
        .clone()
}

#[derive(Clone)]
pub struct AccountClient {
    base: Url,
    http: reqwest::Client,
}

/// A successful answer to a request that carries no account credential.
pub(crate) struct AddReply {
    pub(crate) body: Zeroizing<Vec<u8>>,
    /// The other end of the connection that was used.
    pub(crate) remote: Option<std::net::SocketAddr>,
    /// How long the answer took by the clock of a test's service.
    #[cfg(feature = "test-seam")]
    pub(crate) passed: Duration,
}

impl AccountClient {
    pub fn new(base: &str) -> Result<Self, ClientError> {
        Self::build(base, None)
    }

    /// The same service, reached only from this computer's addresses of one kind: the unspecified
    /// address of IPv4 or of IPv6.
    pub(crate) fn bound_to(&self, local: std::net::IpAddr) -> Result<Self, ClientError> {
        Self::build(self.base.as_str(), Some(local))
    }

    fn build(base: &str, local: Option<std::net::IpAddr>) -> Result<Self, ClientError> {
        // URL parsing discards an empty userinfo marker, so check the raw authority too.
        let has_userinfo = base.split_once(':').is_some_and(|(_, rest)| {
            rest.trim_start_matches(['/', '\\', '\t', '\r', '\n'])
                .split(['/', '\\', '?', '#'])
                .next()
                .is_some_and(|authority| authority.contains('@'))
        });
        let mut base = Url::parse(base).map_err(ClientError::InvalidBaseUrl)?;
        #[cfg(feature = "test-seam")]
        let loopback_http = base.scheme() == "http" && is_loopback(&base);
        #[cfg(not(feature = "test-seam"))]
        let loopback_http = false;
        if base.scheme() != "https" && !loopback_http {
            return Err(ClientError::InsecureBaseUrl);
        }
        if has_userinfo {
            return Err(ClientError::BaseUrlHasUserinfo);
        }
        reject_userinfo(&base)?;
        if base.query().is_some() || base.fragment().is_some() {
            return Err(ClientError::BaseUrlHasQueryOrFragment);
        }
        let trimmed_path = base.path().trim_end_matches('/').to_string();
        base.set_path(&trimmed_path);
        let mut tls = cortexkit_tls::client_config(tls_provider())
            .expect("the aws-lc-rs provider supports rustls's default TLS versions");
        // Preconfigured TLS settings carry their own ALPN list. Reqwest's HTTP/2
        // feature is off here, so offer only HTTP/1.1 as its builder did.
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .user_agent("ck-account/0.1")
            .use_preconfigured_tls(tls)
            .local_address(local)
            .proxy(computer_proxy());
        #[cfg(feature = "test-seam")]
        let builder = if loopback_http {
            builder.no_proxy()
        } else {
            builder
        };
        let http = builder.build()?;
        Ok(Self { base, http })
    }

    pub fn url(&self, path: &str) -> Result<Url, ClientError> {
        let url = self.base.join(path).map_err(ClientError::InvalidBaseUrl)?;
        reject_userinfo(&url)?;
        Ok(url)
    }

    pub fn shares_origin(&self, candidate: &Url) -> bool {
        self.base.scheme() == candidate.scheme()
            && self.base.host_str() == candidate.host_str()
            && self.base.port_or_known_default() == candidate.port_or_known_default()
    }

    pub async fn post<T: DeserializeOwned, B: Serialize>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ClientError> {
        let response = self.http.post(self.url(path)?).json(body).send().await?;
        self.decode(response).await
    }

    pub async fn machine_request<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
        bearer: Option<&str>,
        step_up: Option<&str>,
    ) -> Result<T, ClientError> {
        self.machine_json(method, path, body, bearer, step_up).await
    }

    pub(crate) async fn machine_json<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&impl Serialize>,
        bearer: Option<&str>,
        step_up: Option<&str>,
    ) -> Result<T, ClientError> {
        let request = self.machine_builder(method, path, body, bearer, step_up)?;
        self.decode(request.send().await?).await
    }

    fn machine_builder(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&impl Serialize>,
        bearer: Option<&str>,
        step_up: Option<&str>,
    ) -> Result<reqwest::RequestBuilder, ClientError> {
        let mut request = self.http.request(method, self.url(path)?);
        if let Some(body) = body {
            request = request.json(body);
        }
        if let Some(bearer) = bearer {
            request = request.bearer_auth(bearer);
        }
        if let Some(attestation) = step_up {
            request = request.header("CK-Step-Up", sensitive_header(attestation)?);
        }
        Ok(request)
    }

    /// Asks for the challenge of a new pair. This is the only request that says which copy of
    /// this computer asks, so the header is set here and never on the shared client.
    pub(crate) async fn pair_challenge<T: DeserializeOwned>(
        &self,
        body: &impl Serialize,
        copy: Option<&DeviceCopy>,
    ) -> Result<T, ClientError> {
        let mut request = self
            .http
            .post(self.url("/v1/device/pair/challenge")?)
            .json(body);
        if let Some(copy) = copy {
            request = request.header("CK-Device-Copy", sensitive_header(copy.header_value())?);
        }
        self.decode(request.send().await?).await
    }

    pub(crate) async fn roster_page<T: DeserializeOwned>(
        &self,
        path: &str,
        bearer: &str,
        byte_budget: usize,
    ) -> Result<(T, usize), ClientError> {
        let response = self
            .http
            .get(self.url(path)?)
            .bearer_auth(bearer)
            .send()
            .await?;
        self.decode_bounded(response, byte_budget.min(MAX_RESPONSE_BYTES))
            .await
    }

    /// Sends the JSON bytes saved before a pair registration. The server recognizes
    /// a retry by its body bytes, not by a reserialized JSON value.
    pub(crate) async fn post_saved_json<T: DeserializeOwned>(
        &self,
        path: &str,
        bytes: &[u8],
    ) -> Result<T, ClientError> {
        let response = self
            .http
            .post(self.url(path)?)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes.to_vec())
            .send()
            .await?;
        self.decode(response).await
    }

    /// One request of a computer that is added with a code. The body goes out as it is, because a
    /// repeat has to have the same bytes. A refusal keeps the wait that it names in its body, too.
    pub(crate) async fn add_request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&[u8]>,
        bearer: Option<&str>,
    ) -> Result<AddReply, ClientError> {
        let mut request = self.http.request(method, self.url(path)?);
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.to_vec());
        }
        if let Some(bearer) = bearer {
            request = request.bearer_auth(bearer);
        }
        let response = request.send().await?;
        let remote = response.remote_addr();
        #[cfg(feature = "test-seam")]
        let passed = Duration::from_millis(
            response
                .headers()
                .get("x-test-passed-ms")
                .and_then(|ms| ms.to_str().ok()?.parse().ok())
                .unwrap_or(0),
        );
        let reply = Self::raw_reply(response).await?;
        if !reply.status.is_success() {
            let wait = reply.retry_after.or_else(|| wait_in_body(&reply.body));
            return Err(api_error(reply.status, &reply.body, wait));
        }
        Ok(AddReply {
            body: reply.body,
            remote,
            #[cfg(feature = "test-seam")]
            passed,
        })
    }

    /// Sets the calling machine's label; the success status is the whole result.
    pub async fn rename_machine(&self, label: &str, bearer: &str) -> Result<(), ClientError> {
        let response = self
            .http
            .put(self.url("/v1/machine/keys/self/label")?)
            .bearer_auth(bearer)
            .json(&serde_json::json!({"label": label}))
            .send()
            .await?;
        if response.status().is_success() {
            return Ok(());
        }
        self.decode::<serde::de::IgnoredAny>(response)
            .await
            .map(|_| ())
    }

    pub(crate) async fn relay_request(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer: &str,
    ) -> Result<RawReply, ClientError> {
        let response = self
            .http
            .request(method, self.url(path)?)
            .bearer_auth(bearer)
            .send()
            .await?;
        read_reply(response, MAX_RESPONSE_BYTES).await
    }

    /// A raw machine call whose success body the caller decodes itself, for a route
    /// with more than one documented success shape. A refusal keeps its status and
    /// code, and also its `Retry-After` header when the server sends one.
    pub async fn machine_raw(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
        bearer: Option<&str>,
        step_up: Option<&str>,
    ) -> Result<RawReply, ClientError> {
        let request = self.machine_builder(method, path, body, bearer, step_up)?;
        Self::raw_reply(request.send().await?).await
    }

    /// Like `machine_raw`, with the account and removal headers of a successful reply.
    pub async fn machine_raw_with_metadata(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
        bearer: Option<&str>,
        step_up: Option<&str>,
    ) -> Result<ReplyWithMetadata, ClientError> {
        let response = self
            .machine_builder(method, path, body, bearer, step_up)?
            .send()
            .await?;
        let metadata = success_metadata(&response);
        let reply = Self::raw_reply(response).await?;
        Ok(ReplyWithMetadata { reply, metadata })
    }

    pub(crate) async fn other_removal_step(
        &self,
        path: &str,
        body: &serde_json::Value,
        bearer: &str,
        step_up: Option<&str>,
    ) -> Result<ReplyWithMetadata, RemovalRequestError> {
        let request = self.machine_builder(
            reqwest::Method::POST,
            path,
            Some(body),
            Some(bearer),
            step_up,
        )?;
        self.send_removal_request(request, true).await
    }

    pub(crate) async fn other_removal_decision(
        &self,
        bytes: &[u8],
        bearer: &str,
    ) -> Result<RawReply, RemovalRequestError> {
        let request = self
            .http
            .post(self.url("/v1/machine/removals/other")?)
            .bearer_auth(bearer)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes.to_vec());
        Ok(self.send_removal_request(request, false).await?.reply)
    }

    async fn send_removal_request(
        &self,
        request: reqwest::RequestBuilder,
        with_metadata: bool,
    ) -> Result<ReplyWithMetadata, RemovalRequestError> {
        let request = request.build().map_err(ClientError::from)?;
        let response = self.http.execute(request).await.map_err(|error| {
            if error.is_connect() {
                RemovalRequestError::Request(error.into())
            } else {
                RemovalRequestError::NoResponse(error.into())
            }
        })?;
        let status = response.status();
        let retry_after = retry_after(&response);
        let metadata = if with_metadata {
            success_metadata(&response)
        } else {
            ReplyMetadata::default()
        };
        let reply = Self::raw_reply(response)
            .await
            .map_err(|error| match error {
                ClientError::Terminal(terminal) => RemovalRequestError::Terminal(terminal),
                error => RemovalRequestError::Body {
                    status,
                    retry_after,
                    error,
                },
            })?;
        Ok(ReplyWithMetadata { reply, metadata })
    }

    /// Sends a JSON request without account authorization headers.
    pub async fn public_raw<B: Serialize>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<RawReply, ClientError> {
        self.raw_request(method, path, body, None).await
    }

    pub async fn bearer_post_raw<B: Serialize>(
        &self,
        path: &str,
        body: &B,
        bearer: &str,
    ) -> Result<RawReply, ClientError> {
        self.raw_request(reqwest::Method::POST, path, Some(body), Some(bearer))
            .await
    }

    async fn raw_request<B: Serialize>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
        bearer: Option<&str>,
    ) -> Result<RawReply, ClientError> {
        let mut request = self.http.request(method, self.url(path)?);
        if let Some(body) = body {
            request = request.json(body);
        }
        if let Some(bearer) = bearer {
            request = request.bearer_auth(bearer);
        }
        Self::raw_reply(request.send().await?).await
    }

    async fn raw_reply(response: reqwest::Response) -> Result<RawReply, ClientError> {
        let reply = read_reply(response, MAX_RESPONSE_BYTES).await?;
        if let Some(terminal) = deletion::terminal_reply(reply.status, &reply.body) {
            return Err(ClientError::Terminal(terminal));
        }
        Ok(reply)
    }

    async fn decode<T: DeserializeOwned>(
        &self,
        response: reqwest::Response,
    ) -> Result<T, ClientError> {
        self.decode_bounded(response, MAX_RESPONSE_BYTES)
            .await
            .map(|(value, _)| value)
    }

    async fn decode_bounded<T: DeserializeOwned>(
        &self,
        response: reqwest::Response,
        limit: usize,
    ) -> Result<(T, usize), ClientError> {
        let reply = read_reply(response, limit).await?;
        if !reply.status.is_success() {
            return Err(api_error(reply.status, &reply.body, reply.retry_after));
        }
        serde_json::from_slice(&reply.body)
            .map(|value| (value, reply.body.len()))
            .map_err(ClientError::MalformedResponse)
    }
}

/// Reads a reply of at most `limit` bytes, whatever its status.
async fn read_reply(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<RawReply, ClientError> {
    let status = response.status();
    let retry_after = retry_after(&response);
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(ClientError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(RawReply {
        status,
        retry_after,
        body,
    })
}

fn retry_after(response: &reqwest::Response) -> Option<u64> {
    response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u64>().ok())
}

fn success_metadata(response: &reqwest::Response) -> ReplyMetadata {
    if response.status().is_success() {
        ReplyMetadata::parse(response.headers())
    } else {
        ReplyMetadata::default()
    }
}

/// Keeps the phase of a failed removal request without changing the general client errors.
pub(crate) enum RemovalRequestError {
    Request(ClientError),
    NoResponse(ClientError),
    Body {
        status: StatusCode,
        retry_after: Option<u64>,
        error: ClientError,
    },
    Terminal(TerminalRefusal),
}

impl From<ClientError> for RemovalRequestError {
    fn from(error: ClientError) -> Self {
        Self::Request(error)
    }
}

impl RemovalRequestError {
    pub(crate) fn lost_reply(&self) -> bool {
        match self {
            Self::NoResponse(_) => true,
            Self::Body {
                status,
                error: ClientError::Transport(_),
                ..
            } => status.is_success(),
            _ => false,
        }
    }
}

fn sensitive_header(value: &str) -> Result<HeaderValue, ClientError> {
    let mut value = HeaderValue::from_str(value).map_err(|_| ClientError::InvalidCredential)?;
    value.set_sensitive(true);
    Ok(value)
}

fn reject_userinfo(url: &Url) -> Result<(), ClientError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ClientError::BaseUrlHasUserinfo);
    }
    Ok(())
}

/// A response whose success body the caller decodes itself, for a route with more
/// than one documented success shape.
pub struct RawReply {
    pub status: StatusCode,
    pub retry_after: Option<u64>,
    pub body: Zeroizing<Vec<u8>>,
}

impl RawReply {
    /// The documented refusal of a non-success reply, or `http_error` when the body is
    /// not the closed `{error}` object.
    pub fn refusal(&self) -> Option<(StatusCode, String, Option<u64>)> {
        if self.status.is_success() {
            return None;
        }
        let code = refusal_code(&self.body);
        let wait = named_wait(self.status, &code, &self.body, self.retry_after);
        Some((self.status, code, wait))
    }

    pub(crate) fn api_error(&self) -> ClientError {
        api_error(self.status, &self.body, self.retry_after)
    }
}

pub struct ReplyWithMetadata {
    pub reply: RawReply,
    pub metadata: ReplyMetadata,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ReplyHeader<T> {
    #[default]
    Absent,
    Malformed,
    Present(T),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountFeatures {
    pub removals_other: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemovalScope {
    Account,
    Entry,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RemovalEntry {
    Machine(String),
    Rendezvous(String),
}

impl RemovalEntry {
    fn parse(item: &str) -> Option<Self> {
        let (roster, id) = item.split_once(':')?;
        match roster {
            "machine" if validate_ulid("key_id", id).is_ok() => Some(Self::Machine(id.into())),
            "rendezvous" if validate_hex32("device_id", id).is_ok() => {
                Some(Self::Rendezvous(id.into()))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplyMetadata {
    pub features: ReplyHeader<AccountFeatures>,
    pub removal_scope: ReplyHeader<RemovalScope>,
    pub removal_entries: ReplyHeader<Vec<RemovalEntry>>,
    pub last_approver: ReplyHeader<()>,
}

impl ReplyMetadata {
    pub(crate) fn parse(headers: &HeaderMap) -> Self {
        Self {
            features: list_header(
                headers,
                "ck-account-features",
                |item| {
                    (!item.is_empty()
                        && item
                            .bytes()
                            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-')))
                    .then_some(item == "removals-other")
                },
                |tokens| {
                    Some(AccountFeatures {
                        removals_other: tokens.contains(&true),
                    })
                },
            ),
            removal_scope: single_header(headers, "ck-removal-scope", |value| match value {
                "account" => Some(RemovalScope::Account),
                "entry" => Some(RemovalScope::Entry),
                _ => None,
            }),
            removal_entries: list_header(
                headers,
                "ck-removal-entries",
                RemovalEntry::parse,
                |entries| {
                    let distinct: std::collections::HashSet<_> = entries.iter().collect();
                    (distinct.len() == entries.len()).then_some(entries)
                },
            ),
            last_approver: single_header(headers, "ck-last-approver", |value| {
                (value == "true").then_some(())
            }),
        }
    }

    /// Checks the entry list against the independently advertised scope and the requested target.
    /// An absent list stays absent; a list that does not fit the requested removal is malformed.
    pub fn entries_for_other(
        &self,
        scope: RemovalScope,
        target_key_id: &str,
        own_key_id: &str,
    ) -> ReplyHeader<&[RemovalEntry]> {
        match &self.removal_entries {
            ReplyHeader::Absent => ReplyHeader::Absent,
            ReplyHeader::Malformed => ReplyHeader::Malformed,
            ReplyHeader::Present(entries) => match entries.split_first() {
                Some((RemovalEntry::Machine(first), rest))
                    if first == target_key_id
                        && first != own_key_id
                        && (scope == RemovalScope::Account || rest.is_empty())
                        && !rest.iter().any(
                            |entry| matches!(entry, RemovalEntry::Machine(id) if id == own_key_id),
                        ) =>
                {
                    ReplyHeader::Present(entries)
                }
                _ => ReplyHeader::Malformed,
            },
        }
    }
}

fn single_header<T>(
    headers: &HeaderMap,
    name: &'static str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> ReplyHeader<T> {
    let mut lines = headers.get_all(name).iter();
    let Some(value) = lines.next() else {
        return ReplyHeader::Absent;
    };
    if lines.next().is_some() {
        return ReplyHeader::Malformed;
    }
    value
        .to_str()
        .ok()
        .and_then(parse)
        .map_or(ReplyHeader::Malformed, ReplyHeader::Present)
}

fn list_header<I, T>(
    headers: &HeaderMap,
    name: &'static str,
    parse_item: impl Fn(&str) -> Option<I>,
    finish: impl FnOnce(Vec<I>) -> Option<T>,
) -> ReplyHeader<T> {
    let mut items = Vec::new();
    for line in headers.get_all(name).iter() {
        let Ok(line) = std::str::from_utf8(line.as_bytes()) else {
            return ReplyHeader::Malformed;
        };
        for item in line.split(',') {
            let Some(item) = parse_item(item.trim_matches([' ', '\t'])) else {
                return ReplyHeader::Malformed;
            };
            items.push(item);
        }
    }
    if items.is_empty() {
        ReplyHeader::Absent
    } else {
        finish(items).map_or(ReplyHeader::Malformed, ReplyHeader::Present)
    }
}

fn api_error(status: StatusCode, bytes: &[u8], retry_after: Option<u64>) -> ClientError {
    if let Some(terminal) = deletion::terminal_reply(status, bytes) {
        return ClientError::Terminal(terminal);
    }
    let code = refusal_code(bytes);
    if status == StatusCode::TOO_MANY_REQUESTS && code == "enrollment_cooldown" {
        return ClientError::EnrollmentCooldown(wait_in_body(bytes).or(retry_after));
    }
    let pause = named_wait(status, &code, bytes, retry_after).map(Pause);
    ClientError::Api {
        status,
        code,
        pause,
    }
}

pub(crate) fn wait_in_body(bytes: &[u8]) -> Option<u64> {
    #[derive(Deserialize)]
    struct Wait {
        retry_after_s: u64,
    }
    serde_json::from_slice::<Wait>(bytes)
        .ok()
        .map(|wait| wait.retry_after_s)
}

/// The wait that a refusal asks for, normally in the `Retry-After` header. The answer
/// `approval_unavailable` also has it in its body, so a missing header doesn't lose it.
fn named_wait(status: StatusCode, code: &str, bytes: &[u8], header: Option<u64>) -> Option<u64> {
    header.or_else(|| {
        (status == StatusCode::SERVICE_UNAVAILABLE && code == "approval_unavailable")
            .then(|| wait_in_body(bytes))
            .flatten()
    })
}

/// When to try again after a 429 `rate_limited` refusal: the seconds from `Retry-After`
/// when the server sent one, and otherwise the general sentence for the code.
fn rate_limited_text(seconds: Option<u64>) -> String {
    match seconds {
        Some(seconds) => {
            format!("The service is receiving too many requests. Try again in {seconds} seconds.")
        }
        None => refusal_text("rate_limited")
            .expect("rate_limited has a sentence")
            .to_owned(),
    }
}

/// When a cancelled computer may ask again. Rounded up, so that a person who waits that
/// long is never early.
pub fn cooldown_end(seconds: Option<u64>, approximate: bool) -> String {
    let (count, unit) = match seconds {
        None => return "24 hours after that".into(),
        Some(seconds) if seconds <= 90 * 60 => (seconds.div_ceil(60).max(1), "minute"),
        Some(seconds) => (seconds.div_ceil(60 * 60), "hour"),
    };
    let about = if approximate { "about " } else { "" };
    format!(
        "in {about}{count} {unit}{}",
        if count == 1 { "" } else { "s" }
    )
}

pub const EARLIER_REQUEST_ENDED: &str =
    "An earlier request to join this computer was cancelled or declined.";

fn refusal_code(bytes: &[u8]) -> String {
    serde_json::from_slice::<WireError>(bytes)
        .ok()
        .map(|wire| wire.error)
        .filter(|code| is_printable_code(code))
        .unwrap_or_else(|| "http_error".into())
}

pub fn refusal_text(code: &str) -> Option<&'static str> {
    Some(match code {
        "account_check_unavailable" => {
            "The account could not be checked right now. Try again later."
        }
        "account_in_use" => {
            "The way to sign in that you want to add opens a CortexKit account that holds something, such as a backup. Nothing was changed. If you want to keep that account, start there and add the other way to sign in to it."
        }
        "account_not_active" => "The account is inactive.",
        "activation_pending" => "Activation is pending.",
        "address_has_account" => {
            "This address already has a CortexKit account that you opened with another way to sign in. Nothing was changed. Try again with the way you used before, for example --method passkey."
        }
        "apple_receipt_expired" => "Apple sign-in confirmation expired.",
        "approval_unavailable" => {
            "Approval is temporarily unavailable. Try again later."
        }
        "attestation_expired" => "Sign-in confirmation expired.",
        "attestation_spent" => "Sign-in confirmation was already used.",
        "auth_attempt_expired" => "The sign-in attempt expired.",
        "auth_attempt_spent" => "The sign-in attempt was already used.",
        "auth_failed" => "Authentication failed.",
        "auth_method_mismatch" => "The sign-in method did not match.",
        "authentication_unavailable" => "Authentication is temporarily unavailable.",
        "browser_session_required" => "A verified browser session is required.",
        "challenge_expired" => "The challenge expired.",
        "challenge_spent" => "The challenge has already been used.",
        "completion_expired" => "The completion code expired.",
        "completion_spent" => "The completion code was already used.",
        "consent_denied" => "Sign-in consent was denied.",
        "credential_limit" => "The account has reached its credential limit.",
        "device_approval_required" => "Another device must approve this action.",
        "device_pending" => "The device is awaiting approval.",
        "email_code_expired" => "The email confirmation code expired.",
        "email_code_locked" => "Too many email confirmation attempts.",
        "email_undeliverable" => "This email address refuses our mail for good, so no code can reach it. Sign in another way, or use another email address.",
        "enrollment_cancelled" => "The enrollment was cancelled.",
        "enrollment_conflict" => "The enrollment conflicts with another request.",
        "enrollment_method_unsupported" => "This sign-in method is not enabled for enrollment.",
        "enrollment_not_found" => "The enrollment was not found.",
        "exchange_disabled" => {
            "The account service signs nobody in at the moment. Try again later."
        }
        "fresh_login_required" => "Sign in again to continue.",
        "invalid_code" => "The confirmation code was refused.",
        "invalid_label" | "label_invalid" => "The computer name was refused.",
        "invalid_platform" => "The account service doesn't know this computer's operating system.",
        "invalid_request" => "The request was invalid.",
        "issuance_expired" => "Credential issuance expired.",
        "key_already_enrolled" => "The computer key is already enrolled.",
        "key_retired" => "This computer's key was removed from an account and can't be used again.",
        "enrolled_elsewhere" => "This computer is still in another CortexKit account. On a computer of that account, look for it with `ck account devices list` and with `ck callosum devices list`, and remove it from both. Then sign in here again.",
        "key_limit" => "The account has no place left for another computer. Remove one that you no longer use, then try again.",
        "enroll_limit" => "The account has no place left for another device in Connected Devices. Remove one that you no longer use with `ck callosum devices remove <device>`, then try again.",
        "machine_action_forbidden" => "This computer is not allowed to perform the action.",
        "machine_not_found" => "The computer was not found.",
        "machine_revoked" => "The computer was revoked.",
        "not_first_computer" => "The account has or had a computer already, so this one needs a sign-in in the browser.",
        "not_found" => "The requested resource was not found.",
        "pending_limit" => "Too many devices are waiting to join this account. On one of your computers, run `ck account devices list`, then approve or cancel a waiting request. Then try again.",
        "permit_expired" => "The credential permit expired.",
        "permit_spent" => "The credential permit was already used.",
        "primary_not_active" => "The primary account is inactive.",
        "principal_mismatch" => "The authenticated identity did not match.",
        "provider_denied" => "The sign-in provider denied the request.",
        "provider_error" => "The sign-in provider could not complete the request.",
        "rate_limited" => {
            "The service is receiving too many requests. Try again later."
        }
        "relay_security_unavailable" => "The relay security service is temporarily unavailable.",
        "replacement_conflict" => "The computer replacement conflicts with another request.",
        "revocation_fence" => "The installation changed during sign-in.",
        "security_email_unavailable" => "CortexKit has no confirmed email address for one of the two accounts, so it can't send the warning that this step needs. Sign in to that account with an email code once, then try again.",
        "sequence_exhausted" => {
            "An internal counter of the account is used up, and only we can repair it. Write to help@cortexkit.io."
        }
        "signin_context_required" => "This sign-in is too old or can't add a computer. Sign in again.",
        "signature_invalid" => "The service refused the request's signature.",
        "step_up_required" => "Fresh sign-in confirmation is required.",
        "unauthorized" => "The service did not authorize the request.",
        _ => return None,
    })
}

/// Shown for a refusal this version has no sentence for.
pub(crate) const UNKNOWN_REASON: &str = "This version of ck account doesn't know the reason.";

/// Whether an unknown code from outside is safe to print: a short lowercase name, with no
/// room for a sentence, an address or a terminal control sequence.
pub(crate) fn is_printable_code(code: &str) -> bool {
    (1..=64).contains(&code.len())
        && code.as_bytes()[0].is_ascii_lowercase()
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The sentence for a refusal. If the service named a wait, that is shown beside the sentence,
/// so the sentence itself then names no other time.
pub(crate) fn refusal_sentence(code: &str, pause: Option<Pause>) -> Option<&'static str> {
    let text = refusal_text(code)?;
    Some(match pause {
        Some(_) => text.strip_suffix(" Try again later.").unwrap_or(text),
        None => text,
    })
}

pub(crate) fn refusal_diagnostic(code: &str, pause: Option<Pause>) -> String {
    match refusal_sentence(code, pause) {
        Some(text) => format!("{text} [{code}]"),
        None if is_printable_code(code) => format!("{UNKNOWN_REASON} [{code}]"),
        None => UNKNOWN_REASON.into(),
    }
}

// The sign-in replies below ignore members they don't know, so the service can add one
// without breaking installed versions. Each flow checks that it got exactly the tokens it
// asked for.

#[derive(Deserialize)]
pub struct DeviceStart {
    #[serde(deserialize_with = "secret")]
    pub login_handle: Zeroizing<String>,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<serde_json::Value>,
    pub interval: u64,
    pub expires_in: u64,
}

#[derive(Deserialize)]
pub struct EmailStart {
    #[serde(deserialize_with = "secret")]
    pub login_handle: Zeroizing<String>,
    pub status: String,
}

#[derive(Deserialize)]
pub struct AppleStart {
    #[serde(deserialize_with = "secret")]
    pub login_handle: Zeroizing<String>,
    #[serde(deserialize_with = "secret")]
    pub authorize_url: Zeroizing<String>,
}

#[derive(Deserialize)]
pub struct PasskeyPrepare {
    #[serde(deserialize_with = "secret")]
    pub login_handle: Zeroizing<String>,
    #[serde(deserialize_with = "secret")]
    pub browser_url: Zeroizing<String>,
    pub mode: String,
}

#[derive(Deserialize)]
pub struct LinkPrepare {
    #[serde(deserialize_with = "secret")]
    pub link_handle: Zeroizing<String>,
}

#[derive(Deserialize)]
pub struct FlowResult {
    pub status: String,
    pub retry_after: Option<u64>,
    #[serde(default, deserialize_with = "optional_secret")]
    pub account_jwt: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "optional_secret")]
    pub link_authorization: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "optional_secret")]
    pub link_token: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "optional_secret")]
    pub attestation: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "optional_secret")]
    pub followup_attestation: Option<Zeroizing<String>>,
    pub confirmation: Option<String>,
    pub email_hint: Option<String>,
    pub error_code: Option<String>,
    #[serde(default, deserialize_with = "optional_signin_context")]
    pub signin_context: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
pub struct VerifyResult {
    pub status: String,
    #[serde(default, deserialize_with = "optional_secret")]
    pub account_jwt: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "optional_secret")]
    pub link_authorization: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "optional_secret")]
    pub link_token: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "optional_secret")]
    pub attestation: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "optional_secret")]
    pub followup_attestation: Option<Zeroizing<String>>,
    #[serde(default, deserialize_with = "optional_signin_context")]
    pub signin_context: Option<Zeroizing<String>>,
}

struct Token(Zeroizing<String>);

impl<'de> Deserialize<'de> for Token {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Zeroizing::new(String::deserialize(deserializer)?);
        if value.is_empty() || value.len() > MAX_TOKEN_BYTES {
            return Err(serde::de::Error::custom("invalid credential length"));
        }
        Ok(Self(value))
    }
}

pub(crate) fn secret<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    Token::deserialize(deserializer).map(|token| token.0)
}

pub(crate) fn optional_secret<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<Token>::deserialize(deserializer).map(|value| value.map(|token| token.0))
}

/// The sign-in context the account service issues beside a human JWT is opaque to this
/// client, and it is stored exactly as sent. Its shape is two base64url segments joined
/// by a dot, with no padding, so a value that has extra `=` padding or `+`/`/` characters
/// cannot be one the service minted and is treated as a protocol error.
fn validate_signin_context(value: &str) -> Result<(), ClientError> {
    let malformed = || ClientError::MalformedSigninContext;
    if value.is_empty() || value.len() > MAX_SIGNIN_CONTEXT_LEN {
        return Err(malformed());
    }
    let mut segments = value.split('.');
    let (Some(payload), Some(signature), None) =
        (segments.next(), segments.next(), segments.next())
    else {
        return Err(malformed());
    };
    for segment in [payload, signature] {
        if segment.is_empty()
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            || URL_SAFE_NO_PAD.decode(segment).is_err()
        {
            return Err(malformed());
        }
    }
    Ok(())
}

struct SigninContext(Zeroizing<String>);

impl<'de> Deserialize<'de> for SigninContext {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Zeroizing::new(String::deserialize(deserializer)?);
        validate_signin_context(&value).map_err(serde::de::Error::custom)?;
        Ok(Self(value))
    }
}

/// A missing member is an older reply without provenance, which is not malformed; a
/// member of the wrong type or an ill-formed value is a protocol error.
fn optional_signin_context<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<SigninContext>::deserialize(deserializer).map(|value| value.map(|context| context.0))
}

#[derive(Deserialize)]
pub struct LinkResult {
    pub status: String,
    // Only a finished link has these. One that waits, or was cancelled, has `merge`.
    #[serde(default)]
    pub operation_id: String,
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub absorbed_account_id: String,
    #[serde(default)]
    pub primary_method: String,
    #[serde(default)]
    pub secondary_method: String,
    #[serde(default)]
    pub merge: Option<crate::notice::MergeView>,
    #[serde(default, deserialize_with = "optional_secret")]
    pub account_jwt: Option<Zeroizing<String>>,
    pub error_code: Option<String>,
}

impl std::fmt::Debug for LinkResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinkResult([redacted])")
    }
}

#[derive(Deserialize)]
struct WireError {
    // Any other member, such as a human message, does not decide the local refusal text.
    error: String,
}

/// The seconds after which the service wants to be asked again (`Retry-After`).
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("The service asks you to wait {0} seconds before you try again.")]
pub struct Pause(pub u64);

impl Pause {
    /// The pause that came with the refusal behind `error`, if any.
    pub fn from_error(mut error: &(dyn std::error::Error + 'static)) -> Option<Self> {
        loop {
            if let Some(pause) = error.downcast_ref::<Self>() {
                return Some(*pause);
            }
            error = error.source()?;
        }
    }
}

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("{0}")]
    Terminal(#[source] TerminalRefusal),
    #[error("invalid account-service URL: {0}")]
    InvalidBaseUrl(url::ParseError),
    #[error("account-service URL must use HTTPS")]
    InsecureBaseUrl,
    #[error("account-service URL must not contain userinfo")]
    BaseUrlHasUserinfo,
    #[error("account-service URL must not contain a query or fragment")]
    BaseUrlHasQueryOrFragment,
    #[error("account-service response exceeded 1 MiB")]
    ResponseTooLarge,
    #[error("account-service returned malformed JSON")]
    MalformedResponse(serde_json::Error),
    #[error("account service returned a malformed sign-in context")]
    MalformedSigninContext,
    #[error("account service refused the request ({status}). {}", refusal_diagnostic(.code, *.pause))]
    Api {
        status: StatusCode,
        code: String,
        /// Not part of the message: the command shows it to a person on a line of its own, and
        /// an app finds it as `retry_after_s` beside the message.
        #[source]
        pause: Option<Pause>,
    },
    #[error("{EARLIER_REQUEST_ENDED} The account accepts a new one {}. Run the same command again then.", cooldown_end(*.0, false))]
    EnrollmentCooldown(Option<u64>),
    /// A 429 `rate_limited` refusal that carries `Retry-After` in its seconds, if sent.
    #[error("{}", rate_limited_text(*.0))]
    RateLimited(Option<u64>),
    #[error("{}", transport_error_text(.0))]
    Transport(#[source] reqwest::Error),
    #[error("invalid credential for account-service request")]
    InvalidCredential,
}

impl ClientError {
    /// Delay for repeating a read, not for resending a write whose result may be lost.
    pub(crate) fn retry_read_after(&self, fallback: u64) -> Option<u64> {
        match self {
            Self::Transport(_) => Some(fallback),
            Self::RateLimited(seconds) => Some(seconds.unwrap_or(fallback)),
            Self::Api { status, pause, .. }
                if *status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() =>
            {
                Some(pause.map_or(fallback, |pause| pause.0))
            }
            _ => None,
        }
    }
}

impl From<reqwest::Error> for ClientError {
    fn from(mut error: reqwest::Error) -> Self {
        // Only the server's name is needed for a message. A path or query can carry ids
        // that don't belong in an error or a log.
        if let Some(url) = error.url_mut() {
            url.set_path("");
            url.set_query(None);
        }
        Self::Transport(error)
    }
}

/// What to tell a person when this computer refused the certificate of the other side and the
/// reason is one that they can do something about.
pub(crate) fn certificate_fault_text(error: &reqwest::Error) -> Option<String> {
    let host = error.url().and_then(|url| url.host_str())?;
    refused_certificate_text(host, refused_certificate(error)?)
}

fn refused_certificate_text(host: &str, reason: &rustls::CertificateError) -> Option<String> {
    use rustls::CertificateError as Reason;
    match reason {
        Reason::UnknownIssuer => Some(format!(
            "This computer doesn't trust the certificate of {host}."
        )),
        Reason::Expired
        | Reason::ExpiredContext { .. }
        | Reason::NotValidYet
        | Reason::NotValidYetContext { .. } => Some(format!(
            "By this computer's clock, the certificate of {host} isn't valid. Check the date, the time and the time zone of this computer."
        )),
        _ => None,
    }
}

/// The proxy that a connection has to go through on this computer, looked up again for each
/// new one: from the variables first, then from the macOS or Windows settings. A proxy that
/// doesn't answer is an error, never a reason to go around it.
fn computer_proxy() -> reqwest::Proxy {
    reqwest::Proxy::custom(|url| {
        let proxy = cortexkit_tls::proxy::for_target(
            url.scheme(),
            url.host_str()?,
            url.port_or_known_default()?,
        )?;
        Some(proxy.url())
    })
}

/// What to tell a person whose proxy is the reason for a failure.
pub(crate) fn proxy_fault_text(error: &reqwest::Error) -> Option<&'static str> {
    match cortexkit_tls::fault(error) {
        Fault::ProxyUnreachable => {
            Some("The proxy in this computer's network settings doesn't answer.")
        }
        Fault::ProxyRefused => Some(
            "The proxy in this computer's network settings doesn't connect to CortexKit's service.",
        ),
        Fault::ProxyWantsSignIn => {
            Some("The proxy in this computer's network settings wants a sign-in.")
        }
        _ => None,
    }
}

fn transport_error_text(error: &reqwest::Error) -> String {
    if let Some(text) = certificate_fault_text(error) {
        return text;
    }
    if let Some(text) = proxy_fault_text(error) {
        return text.into();
    }
    let what = if error.is_timeout() {
        "CortexKit's service didn't answer in time."
    } else if error.is_connect() {
        "This computer can't reach CortexKit's service."
    } else {
        "The connection to CortexKit's service broke off."
    };
    format!("{what} Check this computer's internet connection, then try again.")
}

/// Why rustls refused the certificate, if that is the cause anywhere in the chain of `root`.
fn refused_certificate<'a>(
    root: &'a (dyn std::error::Error + 'static),
) -> Option<&'a rustls::CertificateError> {
    let mut pending = vec![root];
    while let Some(error) = pending.pop() {
        if let Some(rustls::Error::InvalidCertificate(reason)) =
            error.downcast_ref::<rustls::Error>()
        {
            return Some(reason);
        }
        // `io::Error::source` returns the boxed error's source rather than the boxed
        // error itself, so follow `get_ref` too to reach the rustls error inside it.
        if let Some(io_error) = error.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io_error.get_ref() {
                let inner: &(dyn std::error::Error + 'static) = inner;
                pending.push(inner);
            }
        }
        if let Some(source) = error.source() {
            pending.push(source);
        }
    }
    None
}

// `reqwest::Url` re-exports the `url` type but not its error module through a stable path.
mod url {
    pub use reqwest::Url;
    pub type ParseError = <Url as std::str::FromStr>::Err;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_transport(base: Url, deadline: Duration) -> AccountClient {
        let mut tls = cortexkit_tls::client_config(tls_provider()).unwrap();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(deadline)
            .use_preconfigured_tls(tls)
            .build()
            .unwrap();
        AccountClient { base, http }
    }

    async fn read_probe(stream: &tokio::net::TcpStream) {
        loop {
            stream.readable().await.unwrap();
            match stream.try_read(&mut [0; 64]) {
                Ok(n) => {
                    assert!(n > 0);
                    return;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("could not read the probe: {error}"),
            }
        }
    }

    #[tokio::test]
    async fn a_refused_connection_or_failed_tls_handshake_is_not_a_lost_decision() {
        for tls in [false, true] {
            let mut server = None;
            let addr = if tls {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                server = Some(tokio::spawn(async move {
                    let (stream, _) = listener.accept().await.unwrap();
                    // The client has started TLS, but the server closes without a handshake.
                    read_probe(&stream).await;
                }));
                addr
            } else {
                // Nothing listens on this port, so the system refuses the connection. A port
                // that a test had and gave back could already belong to another test's server,
                // and macOS doesn't answer on a port that is only bound.
                "127.0.0.1:1".parse().unwrap()
            };
            let scheme = if tls { "https" } else { "http" };
            let client = local_transport(
                format!("{scheme}://{addr}").parse().unwrap(),
                Duration::from_secs(10),
            );
            let result = client.other_removal_decision(b"{}", "local").await;
            assert!(
                matches!(result, Err(RemovalRequestError::Request(ClientError::Transport(error))) if error.is_connect())
            );
            if let Some(server) = server {
                server.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn a_request_timeout_on_an_established_connection_is_a_lost_decision() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (seen, mut received) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            read_probe(&stream).await;
            seen.send(()).unwrap();
            // Keep the connection open with no response until the client times out.
            std::future::pending::<()>().await;
            drop(stream);
        });
        let client = local_transport(
            format!("http://{addr}").parse().unwrap(),
            Duration::from_millis(750),
        );
        let result = client.other_removal_decision(b"{}", "local").await;
        assert!(
            received.try_recv().is_ok(),
            "the request never reached the connection"
        );
        assert!(
            matches!(&result, Err(RemovalRequestError::NoResponse(ClientError::Transport(error))) if error.is_timeout())
        );
        assert!(result.is_err_and(|error| error.lost_reply()));
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
    }

    #[test]
    fn the_reason_for_a_refused_certificate_is_found_inside_other_errors() {
        use rustls::CertificateError::{Expired, NotValidForName, UnknownIssuer};
        for reason in [UnknownIssuer, NotValidForName, Expired] {
            let tls = rustls::Error::InvalidCertificate(reason.clone());
            // The way a failed handshake arrives: the TLS error inside an I/O error.
            let error = std::io::Error::other(tls);
            assert_eq!(refused_certificate(&error), Some(&reason));
        }
        let other = std::io::Error::other(rustls::Error::DecryptError);
        assert_eq!(refused_certificate(&other), None);
    }

    #[test]
    fn a_wrong_clock_and_an_unknown_issuer_are_named_and_other_reasons_are_not() {
        use rustls::{pki_types::UnixTime, CertificateError as Reason};
        let time = |seconds| UnixTime::since_unix_epoch(Duration::from_secs(seconds));
        for (reason, named) in [
            (
                Reason::UnknownIssuer,
                Some("doesn't trust the certificate of host.example."),
            ),
            (
                Reason::Expired,
                Some("Check the date, the time and the time zone"),
            ),
            (
                Reason::ExpiredContext {
                    time: time(2),
                    not_after: time(1),
                },
                Some("Check the date, the time and the time zone"),
            ),
            (
                Reason::NotValidYet,
                Some("Check the date, the time and the time zone"),
            ),
            (
                Reason::NotValidYetContext {
                    time: time(1),
                    not_before: time(2),
                },
                Some("Check the date, the time and the time zone"),
            ),
            (Reason::NotValidForName, None),
        ] {
            let text = refused_certificate_text("host.example", &reason);
            match named {
                Some(named) => assert!(text.unwrap().contains(named), "{reason:?}"),
                None => assert_eq!(text, None),
            }
        }
    }

    #[test]
    fn account_refusals_hide_unrecognized_text() {
        for body in [
            br#"{"error":"secret.account.jwt"}"#.as_slice(),
            br#"{"error":"machine_revoked","error":"auth_failed"}"#,
        ] {
            let error = api_error(StatusCode::FORBIDDEN, body, None);
            assert!(matches!(&error, ClientError::Api { code, .. } if code == "http_error"));
            assert!(!error.to_string().contains("secret.account.jwt"));
        }
        for body in [
            br#"{"error":"machine_revoked"}"#.as_slice(),
            br#"{"error":"machine_revoked","extra":"secret.account.jwt"}"#,
        ] {
            let text = api_error(StatusCode::FORBIDDEN, body, None).to_string();
            assert!(text.contains("The computer was revoked."));
            assert!(!text.contains("secret.account.jwt"));
        }
    }

    #[test]
    fn recorded_sign_in_replies_are_readable() {
        use sha2::{Digest, Sha256};
        const REPLIES: &[u8] = include_bytes!("../tests/fixtures/account-login-v1/replies.json");
        assert_eq!(
            format!("{:x}", Sha256::digest(REPLIES)),
            "5f70367e422902f0eb61c537899b767cfd0e89834b469a423e773e94acc3c8a0"
        );
        let cases: Vec<serde_json::Value> = serde_json::from_slice(REPLIES).unwrap();
        for case in &cases {
            // The recording replaces each secret with its name in angle brackets.
            let body = case["body"]
                .as_str()
                .unwrap()
                .replace("<signin_context>", "YQ.Yg");
            let body = body.as_bytes();
            let status = StatusCode::from_u16(case["status"].as_u64().unwrap() as u16).unwrap();
            let read = if status.is_success() {
                match case["request"]["path"].as_str().unwrap() {
                    "/v1/login/start" => serde_json::from_slice::<DeviceStart>(body).map(drop),
                    "/v1/login/poll" => serde_json::from_slice::<FlowResult>(body).map(drop),
                    "/v1/login/verify" => serde_json::from_slice::<VerifyResult>(body).map(drop),
                    "/v1/login/email/start" => serde_json::from_slice::<EmailStart>(body).map(drop),
                    "/v1/login/apple/start" => serde_json::from_slice::<AppleStart>(body).map(drop),
                    "/v1/login/passkey/prepare" => {
                        serde_json::from_slice::<PasskeyPrepare>(body).map(drop)
                    }
                    path => panic!("no reader for {path}"),
                }
            } else {
                serde_json::from_slice::<WireError>(body).map(drop)
            };
            assert!(read.is_ok(), "{}: {}", case["name"], read.unwrap_err());
        }
    }

    #[test]
    fn sign_in_replies_ignore_members_they_do_not_know() {
        fn reads<T: serde::de::DeserializeOwned>(mut reply: serde_json::Value) {
            reply["added_later"] = serde_json::json!({"nested": [1]});
            assert!(serde_json::from_value::<T>(reply).is_ok());
        }
        use serde_json::json;
        reads::<DeviceStart>(json!({"login_handle": "h", "user_code": "A-1",
            "verification_uri": "https://github.com/login/device", "interval": 5, "expires_in": 900}));
        reads::<EmailStart>(json!({"login_handle": "h", "status": "sent", "expires_in": 600}));
        reads::<AppleStart>(
            json!({"login_handle": "h", "authorize_url": "https://appleid.apple.com/"}),
        );
        reads::<PasskeyPrepare>(json!({"login_handle": "h", "mode": "authenticate",
            "browser_url": "https://account.cortexkit.io/login/passkey#h", "expires_in": 600}));
        for seconds in [600, 1800] {
            reads::<LinkPrepare>(json!({"link_handle": "h", "expires_in": seconds}));
        }
        reads::<FlowResult>(json!({"status": "pending", "retry_after": 5}));
        reads::<VerifyResult>(json!({"status": "complete", "account_jwt": "t"}));
    }

    #[test]
    fn a_new_refusal_code_is_shown_but_never_other_text() {
        let error = api_error(
            StatusCode::FORBIDDEN,
            br#"{"error":"later_reason_2"}"#,
            None,
        );
        assert!(error
            .to_string()
            .ends_with("This version of ck account doesn't know the reason. [later_reason_2]"));
        for code in [
            "",
            "Later",
            "two words",
            "a.b",
            "a\u{1b}[2J",
            "_a",
            &"a".repeat(65),
        ] {
            assert!(!is_printable_code(code), "{}", code.escape_debug());
        }
        assert!(is_printable_code(&"a".repeat(64)));
    }

    #[test]
    fn an_address_that_refuses_mail_for_good_names_the_other_ways() {
        let body = br#"{"error":"email_undeliverable"}"#;
        let text = api_error(StatusCode::UNPROCESSABLE_ENTITY, body, None).to_string();
        assert!(text.contains("refuses our mail for good"), "{text}");
        assert!(text.contains("Sign in another way"), "{text}");
        assert!(text.contains("another email address"), "{text}");
        assert!(!text.contains(UNKNOWN_REASON), "{text}");
    }

    #[test]
    fn a_wait_in_the_body_counts_and_no_other_time_is_named_beside_it() {
        let body = br#"{"error":"approval_unavailable","retry_after_s":300}"#;
        let busy = |header| api_error(StatusCode::SERVICE_UNAVAILABLE, body, header);
        for (header, wait) in [(None, 300), (Some(7), 7)] {
            let error = busy(header);
            assert_eq!(Pause::from_error(&error), Some(Pause(wait)));
            assert!(!error.to_string().contains("in a minute"), "{error}");
            let raw = RawReply {
                status: StatusCode::SERVICE_UNAVAILABLE,
                retry_after: header,
                body: Zeroizing::new(body.to_vec()),
            };
            assert_eq!(raw.refusal().unwrap().2, Some(wait));
        }
        let bare = br#"{"error":"approval_unavailable"}"#;
        let error = api_error(StatusCode::SERVICE_UNAVAILABLE, bare, None);
        assert_eq!(Pause::from_error(&error), None);
        assert!(error.to_string().contains("Try again later."));
        // No other refusal is documented to have the wait in its body.
        let other = br#"{"error":"rate_limited","retry_after_s":300}"#;
        let error = api_error(StatusCode::TOO_MANY_REQUESTS, other, None);
        assert_eq!(Pause::from_error(&error), None);
    }

    #[test]
    fn shared_refusal_uses_only_the_named_wait_and_has_no_numeric_fallback() {
        for (status, code, sentence) in [
            (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "The service is receiving too many requests.",
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "account_check_unavailable",
                "The account could not be checked right now.",
            ),
        ] {
            let body = serde_json::json!({"error": code}).to_string();
            let prefix = format!("account service refused the request ({status}).");
            let error = api_error(status, body.as_bytes(), Some(37));
            assert_eq!(error.to_string(), format!("{prefix} {sentence} [{code}]"));
            assert_eq!(Pause::from_error(&error), Some(Pause(37)));
            let error = api_error(status, body.as_bytes(), None);
            assert_eq!(
                error.to_string(),
                format!("{prefix} {sentence} Try again later. [{code}]")
            );
            assert_eq!(Pause::from_error(&error), None);
        }
    }

    #[test]
    fn a_cooldown_says_when_it_ends() {
        let text = |body: &[u8], header| {
            api_error(StatusCode::TOO_MANY_REQUESTS, body, header).to_string()
        };
        for (seconds, end) in [
            (0, "in 1 minute."),
            (61, "in 2 minutes."),
            (5401, "in 2 hours."),
            (86_400, "in 24 hours."),
        ] {
            let body = format!(r#"{{"error":"enrollment_cooldown","retry_after_s":{seconds}}}"#);
            assert!(text(body.as_bytes(), None).contains(end), "{seconds}");
        }
        let bare = br#"{"error":"enrollment_cooldown"}"#;
        assert!(text(bare, Some(3600)).contains("in 60 minutes."));
        assert!(text(bare, None).contains("24 hours after that."));
        assert!(
            !text(br#"{"error":"rate_limited","retry_after_s":60}"#, None).contains("cancelled")
        );
    }

    #[test]
    fn ordinary_credentials_cannot_be_empty_or_unbounded() {
        assert!(
            serde_json::from_str::<VerifyResult>(r#"{"status":"complete","account_jwt":""}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<VerifyResult>(
            r#"{"status":"complete","account_jwt":"a","account_jwt":"b"}"#
        )
        .is_err());
        let long =
            serde_json::json!({"status":"complete","account_jwt":"x".repeat(MAX_TOKEN_BYTES + 1)});
        assert!(serde_json::from_value::<VerifyResult>(long).is_err());
    }

    #[test]
    fn step_up_headers_and_link_jwts_are_redacted_in_debug() {
        let marker = "secret.account.jwt";
        let value = sensitive_header(marker).unwrap();
        assert!(value.is_sensitive());
        assert_eq!(value.to_str().unwrap(), marker);
        assert!(!format!("{value:?}").contains(marker));
        let reply: LinkResult = serde_json::from_value(serde_json::json!({
            "status":"committed", "operation_id":"operation", "account_id":"primary",
            "absorbed_account_id":"secondary", "primary_method":"email", "secondary_method":"github",
            "account_jwt":marker,
        })).unwrap();
        assert!(!format!("{reply:?}").contains(marker));
    }
}
