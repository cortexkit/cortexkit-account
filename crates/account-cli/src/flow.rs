use std::{
    io::{self, BufRead, IsTerminal, Write},
    str::FromStr,
    time::{Duration, Instant},
};

use clap::ValueEnum;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use thiserror::Error;
use tokio::time::sleep;
use zeroize::Zeroizing;

use crate::{
    browser::Opening,
    client::{
        refusal_diagnostic, AccountClient, AppleStart, DeviceStart, EmailStart, FlowResult,
        PasskeyPrepare, VerifyResult,
    },
    deletion::{CompletedSignIn, SIGN_IN_INTENT},
    proof::{ProofAction, ProofError, ProofKey},
};

const MAX_CEREMONY: Duration = Duration::from_secs(30 * 60);
const MAX_POLL_INTERVAL: u64 = 30;
const POLL_RESULT_REPLAY: Duration = Duration::from_secs(60);
const MAX_TERMINAL_LINE: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum LoginMethod {
    Github,
    Google,
    Email,
    Apple,
    Passkey,
}

impl LoginMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Google => "google",
            Self::Email => "email",
            Self::Apple => "apple",
            Self::Passkey => "passkey",
        }
    }
}

impl FromStr for LoginMethod {
    type Err = FlowError;
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "github" => Ok(Self::Github),
            "google" => Ok(Self::Google),
            "email" => Ok(Self::Email),
            "apple" => Ok(Self::Apple),
            "passkey" => Ok(Self::Passkey),
            _ => Err(FlowError::UnknownMethod(raw.to_string())),
        }
    }
}

pub enum Binding<'a> {
    Ordinary,
    AccountDelete,
    CatalogKey(CatalogBinding<'a>),
    CatalogClaim {
        followup: CatalogBinding<'a>,
    },
    Primary {
        link_handle: &'a str,
    },
    Secondary {
        link_handle: &'a str,
        authorization: &'a str,
        key: &'a ProofKey,
        claims: &'a LinkClaims,
    },
}

#[derive(Clone, Copy, serde::Serialize)]
pub struct CatalogBinding<'a> {
    pub action: &'static str,
    pub scope: &'a str,
    pub public_key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<&'a str>,
}

#[derive(Deserialize)]
// Link JWTs carry standard issuer, audience and expiry claims verified by the service.
// Only the claims used in the locally reconstructed proof are read here.
pub struct LinkClaims {
    pub jti: String,
    pub link_handle: String,
    pub secondary_method: String,
    pub primary_method: Option<String>,
    pub primary_email: Option<String>,
    pub secondary_email: Option<String>,
}

/// A completed sign-in: a session JWT, link token, or catalog attestation according
/// to the requested binding. Only ordinary sign-in carries a sign-in context.
pub struct Authenticated {
    pub token: Zeroizing<String>,
    pub signin_context: Option<Zeroizing<String>>,
    pub catalog_followup: Option<CatalogFollowup>,
    pub deletion_attestation: Option<Zeroizing<String>>,
}

/// A claim sign-in also authorizes the claim HTTP call and the separate first-key write.
pub struct CatalogFollowup {
    pub account_jwt: Zeroizing<String>,
    pub attestation: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DeletionPoll {
    Complete(CompletedSignIn),
    Waiting(Box<FlowResult>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DeletionVerify {
    Complete(CompletedSignIn),
    Refused(Box<VerifyResult>),
}

fn deletion_authenticated(result: CompletedSignIn) -> Authenticated {
    let (token, attestation) = result.credentials();
    Authenticated {
        token,
        signin_context: None,
        catalog_followup: None,
        deletion_attestation: Some(attestation),
    }
}

fn deletion_sign_in_error(error: crate::client::ClientError) -> FlowError {
    match error {
        crate::client::ClientError::MalformedResponse(_) => FlowError::InvalidDeletionCompletion,
        other => other.into(),
    }
}

pub async fn authenticate(
    client: &AccountClient,
    method: LoginMethod,
    email: Option<&str>,
    register_passkey: bool,
    binding: Binding<'_>,
    no_browser: bool,
) -> Result<Authenticated, FlowError> {
    match method {
        LoginMethod::Github | LoginMethod::Google => {
            device_flow(
                client,
                method,
                binding,
                DeviceOutput::Terminal { no_browser },
            )
            .await
        }
        LoginMethod::Email => {
            let email = match email {
                Some(value) => value.to_string(),
                None => prompt("Email address: ")?,
            };
            email_flow(client, &email, binding).await
        }
        LoginMethod::Apple => apple_flow(client, binding, no_browser).await,
        LoginMethod::Passkey => passkey_flow(client, register_passkey, binding, no_browser).await,
    }
}

type DeviceLink<'a> = dyn Fn(&Url, &str) -> io::Result<()> + 'a;

enum DeviceOutput<'a> {
    Terminal { no_browser: bool },
    Link(&'a DeviceLink<'a>),
}

/// A caller displays the provider's device link and code without opening a browser or
/// collecting terminal input. The account exchange is the same as for terminal sign-in.
pub async fn authenticate_device(
    client: &AccountClient,
    method: LoginMethod,
    binding: Binding<'_>,
    link: impl Fn(&Url, &str) -> io::Result<()>,
) -> Result<Authenticated, FlowError> {
    match method {
        LoginMethod::Github | LoginMethod::Google => {
            device_flow(client, method, binding, DeviceOutput::Link(&link)).await
        }
        LoginMethod::Email | LoginMethod::Apple | LoginMethod::Passkey => {
            Err(FlowError::UnknownMethod(method.as_str().into()))
        }
    }
}

async fn device_flow(
    client: &AccountClient,
    method: LoginMethod,
    binding: Binding<'_>,
    output: DeviceOutput<'_>,
) -> Result<Authenticated, FlowError> {
    let mut body = Map::from_iter([("method".into(), json!(method.as_str()))]);
    add_binding(&mut body, method, &binding)?;
    let started: DeviceStart = client.post("/v1/login/start", &body).await?;
    let deadline = ceremony_deadline(Instant::now(), started.expires_in)?;
    let verification_uri = validate_browser_url(
        &started.verification_uri,
        BrowserTarget::Device(method),
        client,
        None,
    )?;
    if started.user_code.is_empty()
        || started.user_code.len() > 32
        || !started
            .user_code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        || started.user_code == started.login_handle.as_str()
        || (matches!(output, DeviceOutput::Link(_))
            && !started.login_handle.is_empty()
            && started.user_code.contains(started.login_handle.as_str()))
    {
        return Err(FlowError::InvalidDeviceCode);
    }
    match output {
        DeviceOutput::Terminal { no_browser } => {
            println!(
                "Authorization page: {}\nDevice code: {}",
                verification_uri, started.user_code
            );
            if should_pause_before_browser(no_browser, io::stdin().is_terminal()) {
                let _ =
                    prompt("Copy the device code above, then press Enter to open the browser: ")?;
            }
            open_browser(&verification_uri, no_browser)?;
        }
        DeviceOutput::Link(link) => {
            let complete = started
                .verification_uri_complete
                .as_ref()
                .and_then(Value::as_str)
                .and_then(|raw| complete_device_url(raw, &verification_uri, &started.user_code));
            link(
                complete.as_ref().unwrap_or(&verification_uri),
                &started.user_code,
            )?;
        }
    }

    let mut wait = started.interval;
    let mut retry_wait = None;
    loop {
        sleep(poll_delay(
            Instant::now(),
            deadline,
            retry_wait.take().unwrap_or(wait),
        )?)
        .await;
        let sent_at = Instant::now();
        let remaining = poll_remaining(sent_at, deadline)?;
        #[derive(serde::Serialize)]
        struct Poll<'a> {
            login_handle: &'a str,
        }
        let body = Poll {
            login_handle: &started.login_handle,
        };
        let reply = if matches!(binding, Binding::AccountDelete) {
            match tokio::time::timeout(remaining, client.post("/v1/login/poll", &body))
                .await
                .map_err(|_| FlowError::Expired)?
            {
                Ok(DeletionPoll::Complete(result)) => return Ok(deletion_authenticated(result)),
                Ok(DeletionPoll::Waiting(result)) if result.status == "complete" => {
                    return Err(FlowError::InvalidDeletionCompletion);
                }
                Ok(DeletionPoll::Waiting(result)) => Ok(*result),
                Err(error) => Err(deletion_sign_in_error(error)),
            }
        } else {
            tokio::time::timeout(remaining, client.post("/v1/login/poll", &body))
                .await
                .map_err(|_| FlowError::Expired)?
                .map_err(FlowError::from)
        };
        let result = match reply {
            Ok(result) => result,
            Err(error) => {
                if let FlowError::Client(cause) = &error {
                    if let Some(seconds) = cause.retry_read_after(wait) {
                        let seconds = if matches!(cause, crate::client::ClientError::Transport(_)) {
                            wait_after_lost_poll(seconds, sent_at.elapsed())
                        } else {
                            seconds
                        };
                        retry_wait = Some(seconds);
                        continue;
                    }
                }
                return Err(error);
            }
        };
        match result.status.as_str() {
            "pending" | "slow_down" | "provider_error" => {
                wait = result.retry_after.unwrap_or(wait);
            }
            "confirmation_required" => {
                if result.confirmation.as_deref() != Some("email") {
                    return Err(FlowError::UnexpectedStatus);
                }
                if matches!(output, DeviceOutput::Link(_)) {
                    return Err(FlowError::ConfirmationRequiresInput);
                }
                println!("A merge-confirmation code was sent to the primary email address.");
                return verify_code(client, &started.login_handle, binding).await;
            }
            "complete" => return token_from_flow(result, &binding),
            "denied" => {
                return Err(FlowError::Denied(
                    result
                        .error_code
                        .unwrap_or_else(|| "provider_denied".into()),
                ))
            }
            "expired" => return Err(FlowError::Expired),
            _ => return Err(FlowError::UnexpectedStatus),
        }
    }
}

/// Prefer the service's complete URI only if it adds exactly the public device code to the
/// same validated page. Otherwise the person can still type the code at the base address.
fn complete_device_url(raw: &str, base: &Url, code: &str) -> Option<Url> {
    let url = Url::parse(raw).ok()?;
    let mut query = url.query_pairs();
    let (name, value) = query.next()?;
    if name != "user_code" || value != code || query.next().is_some() {
        return None;
    }
    let mut without_code = url.clone();
    without_code.set_query(None);
    (&without_code == base).then_some(url)
}

fn ceremony_deadline(now: Instant, seconds: u64) -> Result<Instant, FlowError> {
    now.checked_add(Duration::from_secs(seconds).min(MAX_CEREMONY))
        .ok_or(FlowError::Expired)
}

fn poll_remaining(now: Instant, deadline: Instant) -> Result<Duration, FlowError> {
    deadline
        .checked_duration_since(now)
        .filter(|time| !time.is_zero())
        .ok_or(FlowError::Expired)
}

/// The service could have completed the poll as soon as it was sent, and keeps that result
/// for a limited time. This leaves time to ask for it again before then.
fn wait_after_lost_poll(seconds: u64, since_sent: Duration) -> u64 {
    let left = POLL_RESULT_REPLAY.saturating_sub(since_sent).as_secs();
    seconds.min(left.saturating_sub(1))
}

fn poll_delay(now: Instant, deadline: Instant, seconds: u64) -> Result<Duration, FlowError> {
    Ok(
        Duration::from_secs(seconds.clamp(1, MAX_POLL_INTERVAL))
            .min(poll_remaining(now, deadline)?),
    )
}

async fn email_flow(
    client: &AccountClient,
    email: &str,
    binding: Binding<'_>,
) -> Result<Authenticated, FlowError> {
    let mut body = Map::from_iter([("email".into(), json!(email))]);
    add_binding(&mut body, LoginMethod::Email, &binding)?;
    let started: EmailStart = client.post("/v1/login/email/start", &body).await?;
    if started.status != "sent" {
        return Err(FlowError::Denied(started.status));
    }
    println!("A code was sent to your email address. Check spam if it is not in your inbox.");
    verify_code(client, &started.login_handle, binding).await
}

async fn apple_flow(
    client: &AccountClient,
    binding: Binding<'_>,
    no_browser: bool,
) -> Result<Authenticated, FlowError> {
    let mut body = Map::new();
    add_binding(&mut body, LoginMethod::Apple, &binding)?;
    let started: AppleStart = client.post("/v1/login/apple/start", &body).await?;
    let authorize_url = crate::oauth::authorization_url(
        &started.authorize_url,
        crate::oauth::Provider::HumanApple,
        client,
        Some(&started.login_handle),
        &[],
    )
    .ok_or(FlowError::UnsafeBrowserUrl)?;
    println!("Complete Sign in with Apple in your browser.");
    open_browser(&authorize_url, no_browser)?;
    verify_code(client, &started.login_handle, binding).await
}

async fn passkey_flow(
    client: &AccountClient,
    register: bool,
    binding: Binding<'_>,
    no_browser: bool,
) -> Result<Authenticated, FlowError> {
    let mut body = Map::from_iter([(
        "mode".into(),
        json!(if register { "register" } else { "authenticate" }),
    )]);
    add_binding(&mut body, LoginMethod::Passkey, &binding)?;
    let started: PasskeyPrepare = client.post("/v1/login/passkey/prepare", &body).await?;
    let expected_mode = if register { "register" } else { "authenticate" };
    if started.mode != expected_mode {
        return Err(FlowError::BindingMismatch);
    }
    let browser_url = validate_browser_url(
        &started.browser_url,
        BrowserTarget::Passkey,
        client,
        Some(&started.login_handle),
    )?;
    println!("Complete the passkey ceremony in your browser.");
    open_browser(&browser_url, no_browser)?;
    verify_code(client, &started.login_handle, binding).await
}

/// Asks for the code that the browser or the email shows, again after a typing mistake. The
/// service ends the sign-in after too many wrong ones.
async fn verify_code(
    client: &AccountClient,
    login_handle: &str,
    binding: Binding<'_>,
) -> Result<Authenticated, FlowError> {
    let mut mistake = None;
    loop {
        let code = prompt_secret("CortexKit confirmation code: ")?;
        // The input ended, or the person gave up.
        if code.is_empty() {
            return Err(mistake.unwrap_or(FlowError::InvalidCode));
        }
        let wrong = if code.len() != 8 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            FlowError::InvalidCode
        } else {
            match verify_once(client, login_handle, &code, &binding).await {
                Err(FlowError::WrongCode) => FlowError::WrongCode,
                other => return other,
            }
        };
        println!("{wrong} Type it again, or press Enter to stop.");
        mistake = Some(wrong);
    }
}

async fn verify_once(
    client: &AccountClient,
    login_handle: &str,
    code: &str,
    binding: &Binding<'_>,
) -> Result<Authenticated, FlowError> {
    #[derive(serde::Serialize)]
    struct Verify<'a> {
        login_handle: &'a str,
        code: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        client_nonce: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        client_signature: Option<&'a str>,
    }
    let mut body = Verify {
        login_handle,
        code,
        client_nonce: None,
        client_signature: None,
    };
    let proof;
    if let Binding::Secondary {
        link_handle,
        key,
        claims,
        ..
    } = binding
    {
        proof = key.sign(
            ProofAction::SecondaryConfirm,
            &claims.jti,
            link_handle,
            &claims.secondary_method,
        )?;
        body.client_nonce = Some(&proof.client_nonce);
        body.client_signature = Some(&proof.client_signature);
    }
    let result: VerifyResult = if matches!(binding, Binding::AccountDelete) {
        match client
            .post("/v1/login/verify", &body)
            .await
            .map_err(deletion_sign_in_error)?
        {
            DeletionVerify::Complete(result) => return Ok(deletion_authenticated(result)),
            DeletionVerify::Refused(result) if result.status == "complete" => {
                return Err(FlowError::InvalidDeletionCompletion);
            }
            DeletionVerify::Refused(result) => *result,
        }
    } else {
        client.post("/v1/login/verify", &body).await?
    };
    match result.status.as_str() {
        "complete" => token_from_verify(result, binding),
        "invalid" => Err(FlowError::WrongCode),
        "too_many_attempts" => Err(FlowError::TooManyCodes),
        // The service doesn't say which of the two it is.
        "expired" => Err(FlowError::CodeExpired),
        _ => Err(FlowError::Denied(result.status)),
    }
}

fn add_binding(
    body: &mut Map<String, Value>,
    method: LoginMethod,
    binding: &Binding<'_>,
) -> Result<(), FlowError> {
    match binding {
        Binding::Ordinary => {}
        Binding::AccountDelete => {
            body.insert("intent".into(), json!(SIGN_IN_INTENT));
        }
        Binding::CatalogKey(binding) => {
            body.insert("intent".into(), json!("catalog_key"));
            body.insert("catalog_binding".into(), json!(binding));
        }
        Binding::CatalogClaim { followup } => {
            let mut claim = json!({"action": "claim", "scope": followup.scope});
            if let Some(org) = followup.org {
                claim["org"] = json!(org);
            }
            body.insert("intent".into(), json!("catalog_key"));
            body.insert("catalog_binding".into(), claim);
            body.insert("catalog_followup_binding".into(), json!(followup));
        }
        Binding::Primary { link_handle } => {
            body.insert("intent".into(), json!("link_primary"));
            body.insert("link_handle".into(), json!(link_handle));
        }
        Binding::Secondary {
            link_handle,
            authorization,
            key,
            claims,
        } => {
            if claims.link_handle != *link_handle || claims.secondary_method != method.as_str() {
                return Err(FlowError::BindingMismatch);
            }
            let proof = key.sign(
                ProofAction::SecondaryStart,
                &claims.jti,
                link_handle,
                method.as_str(),
            )?;
            body.insert("link_handle".into(), json!(link_handle));
            body.insert("link_authorization".into(), json!(authorization));
            body.insert("client_nonce".into(), json!(proof.client_nonce));
            body.insert("client_signature".into(), json!(proof.client_signature));
        }
    }
    Ok(())
}

fn token_from_flow(result: FlowResult, binding: &Binding<'_>) -> Result<Authenticated, FlowError> {
    let FlowResult {
        account_jwt,
        link_authorization,
        link_token,
        attestation,
        followup_attestation,
        signin_context,
        ..
    } = result;
    expected_token(
        account_jwt,
        link_authorization,
        link_token,
        attestation,
        followup_attestation,
        signin_context,
        binding,
    )
}

fn token_from_verify(
    result: VerifyResult,
    binding: &Binding<'_>,
) -> Result<Authenticated, FlowError> {
    let VerifyResult {
        account_jwt,
        link_authorization,
        link_token,
        attestation,
        followup_attestation,
        signin_context,
        ..
    } = result;
    expected_token(
        account_jwt,
        link_authorization,
        link_token,
        attestation,
        followup_attestation,
        signin_context,
        binding,
    )
}

fn expected_token(
    account: Option<Zeroizing<String>>,
    primary: Option<Zeroizing<String>>,
    secondary: Option<Zeroizing<String>>,
    attestation: Option<Zeroizing<String>>,
    followup: Option<Zeroizing<String>>,
    signin_context: Option<Zeroizing<String>>,
    binding: &Binding<'_>,
) -> Result<Authenticated, FlowError> {
    let token_count = account.is_some() as u8
        + primary.is_some() as u8
        + secondary.is_some() as u8
        + attestation.is_some() as u8
        + followup.is_some() as u8;
    if matches!(binding, Binding::CatalogClaim { .. }) {
        let token = required_secret(attestation)?;
        let account_jwt = required_secret(account)?;
        let attestation = required_secret(followup)?;
        if token_count != 3 {
            return Err(FlowError::AmbiguousTokenResponse);
        }
        return Ok(Authenticated {
            token,
            signin_context: None,
            catalog_followup: Some(CatalogFollowup {
                account_jwt,
                attestation,
            }),
            deletion_attestation: None,
        });
    }
    let token = match binding {
        Binding::Ordinary => account,
        Binding::AccountDelete => unreachable!("deletion sign-in uses a closed completion reply"),
        Binding::CatalogKey(_) => attestation.filter(|token| !token.is_empty()),
        Binding::CatalogClaim { .. } => unreachable!("claim sign-in has three credentials"),
        Binding::Primary { .. } => primary,
        Binding::Secondary { .. } => secondary,
    }
    .ok_or(FlowError::MissingExpectedToken)?;
    if token_count != 1 {
        return Err(FlowError::AmbiguousTokenResponse);
    }
    // The sign-in context is bound to the session JWT, not to link tokens or attestations.
    let signin_context = match binding {
        Binding::Ordinary => signin_context,
        _ => None,
    };
    Ok(Authenticated {
        token,
        signin_context,
        catalog_followup: None,
        deletion_attestation: None,
    })
}

fn required_secret(secret: Option<Zeroizing<String>>) -> Result<Zeroizing<String>, FlowError> {
    secret
        .filter(|value| !value.is_empty())
        .ok_or(FlowError::MissingExpectedToken)
}

pub fn decode_link_claims(token: &str) -> Result<LinkClaims, FlowError> {
    let payload = token.split('.').nth(1).ok_or(FlowError::MalformedToken)?;
    crate::machine::decode_unique_payload(payload).map_err(|_| FlowError::MalformedToken)
}

pub fn prompt(label: &str) -> Result<String, FlowError> {
    write_prompt(label)?;
    read_prompt_line(io::stdin().lock()).map(|line| line.to_string())
}

/// Like `prompt`, but distinguishes Enter from an input stream that ended without an answer.
pub(crate) fn prompt_optional(label: &str) -> Result<Option<Zeroizing<String>>, FlowError> {
    write_prompt(label)?;
    read_optional_prompt_line(io::stdin().lock())
}

pub(crate) fn prompt_secret(label: &str) -> Result<Zeroizing<String>, FlowError> {
    let stdin = io::stdin();
    let echo = if stdin.is_terminal() {
        Some(crate::terminal_echo::Guard::disable()?)
    } else {
        None
    };
    write_prompt(label)?;
    let result = read_prompt_line(stdin.lock());
    if let Some(echo) = echo {
        drop(echo);
        writeln!(io::stdout().lock())?;
    }
    result
}

fn write_prompt(label: &str) -> io::Result<()> {
    let mut output = io::stdout().lock();
    output.write_all(label.as_bytes())?;
    output.flush()
}

fn read_prompt_line(input: impl BufRead) -> Result<Zeroizing<String>, FlowError> {
    Ok(read_optional_prompt_line(input)?.unwrap_or_default())
}

fn read_optional_prompt_line(input: impl BufRead) -> Result<Option<Zeroizing<String>>, FlowError> {
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .take(MAX_TERMINAL_LINE + 1)
        .read_until(b'\n', &mut bytes)?;
    if bytes.len() as u64 > MAX_TERMINAL_LINE {
        return Err(FlowError::InputTooLong);
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    let line = std::str::from_utf8(&bytes).map_err(|_| FlowError::InvalidInputEncoding)?;
    Ok(Some(Zeroizing::new(line.trim().to_string())))
}

enum BrowserTarget {
    Device(LoginMethod),
    Passkey,
}

fn validate_browser_url(
    raw: &str,
    target: BrowserTarget,
    client: &AccountClient,
    expected_fragment: Option<&str>,
) -> Result<Url, FlowError> {
    let url = Url::parse(raw).map_err(|_| FlowError::UnsafeBrowserUrl)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(FlowError::UnsafeBrowserUrl);
    }
    let accepted = match target {
        BrowserTarget::Device(LoginMethod::Github) => {
            url.scheme() == "https"
                && url.port_or_known_default() == Some(443)
                && url.host_str() == Some("github.com")
                && url.path() == "/login/device"
                && url.query().is_none()
                && url.fragment().is_none()
        }
        BrowserTarget::Device(LoginMethod::Google) => {
            url.scheme() == "https"
                && url.port_or_known_default() == Some(443)
                && matches!(url.host_str(), Some("google.com" | "www.google.com"))
                && url.path() == "/device"
                && url.query().is_none()
                && url.fragment().is_none()
        }
        BrowserTarget::Device(_) => false,
        BrowserTarget::Passkey => {
            client.shares_origin(&url)
                && url.path() == "/login/passkey"
                && url.query().is_none()
                && url.fragment() == expected_fragment
        }
    };
    if !accepted {
        return Err(FlowError::UnsafeBrowserUrl);
    }
    Ok(url)
}

fn should_pause_before_browser(no_browser: bool, stdin_is_terminal: bool) -> bool {
    !no_browser && stdin_is_terminal
}

pub fn open_browser(url: &Url, no_browser: bool) -> Result<(), FlowError> {
    if no_browser {
        println!("Open this URL manually: {url}");
        return Ok(());
    }
    if !try_open_browser(url) {
        println!("Could not open a browser. Open this URL manually: {url}");
    }
    Ok(())
}

/// Launch the platform browser without writing to the caller's output streams. Waits at
/// most a second to see whether that fails, never until the browser is closed.
pub fn try_open_browser(url: &Url) -> bool {
    start_browser(url).opened()
}

pub(crate) fn start_browser(url: &Url) -> Opening {
    // Test builds can record the URL in a file instead of launching a real browser,
    // so a test can check exactly when and what this command would have opened.
    #[cfg(feature = "test-seam")]
    if let Some(log) = std::env::var_os("CK_ACCOUNT_TEST_BROWSER_LOG") {
        use std::io::Write as _;
        return Opening::settled(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(log)
                .and_then(|mut file| writeln!(file, "{url}"))
                .is_ok()
                // A browser that got the address and still counts as not started.
                && std::env::var_os("CK_ACCOUNT_TEST_BROWSER_FAILS").is_none(),
        );
    }
    crate::browser::open(url)
}

/// Whether a test build was told to treat piped input and output as a terminal.
/// Release builds never are.
pub fn terminal_assumed() -> bool {
    #[cfg(feature = "test-seam")]
    let assumed = std::env::var_os("CK_ACCOUNT_TEST_ASSUME_TTY").is_some();
    #[cfg(not(feature = "test-seam"))]
    let assumed = false;
    assumed
}

#[derive(Debug, Error)]
pub enum FlowError {
    #[error(transparent)]
    Client(#[from] crate::client::ClientError),
    #[error(transparent)]
    Proof(#[from] ProofError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("unsupported login method")]
    UnknownMethod(String),
    #[error("No sign-in option was chosen, so no new sign-in was started.")]
    SignInNotChosen,
    #[error("Sign-in stopped. No completion code was sent.")]
    NoCompletionCode,
    #[error("This sign-in needs an email confirmation code that cannot be entered here.")]
    ConfirmationRequiresInput,
    #[error("Your account has no sign-in method that can confirm this change. It needs GitHub, Google, Apple or a passkey; an email code isn't enough. Add GitHub, Google or Apple with `ck account link`, then try again.")]
    NoConfirmationMethod,
    #[error("An email code can't confirm this change. Use GitHub, Google, Apple or a passkey, or leave out --method to choose from your account's methods.")]
    MethodCannotConfirm,
    #[error("login expired before completion")]
    Expired,
    #[error("login was refused. {}", refusal_diagnostic(.0, None))]
    Denied(String),
    #[error("account service returned an unexpected sign-in status")]
    UnexpectedStatus,
    #[error("account service returned an invalid device code")]
    InvalidDeviceCode,
    #[error("terminal input line is too long")]
    InputTooLong,
    #[error("terminal input is not UTF-8")]
    InvalidInputEncoding,
    #[error("The confirmation code has exactly eight digits.")]
    InvalidCode,
    #[error("This code isn't right.")]
    WrongCode,
    #[error("The code was wrong too many times. Run the command again to get a new one.")]
    TooManyCodes,
    #[error("This code has expired or belongs to another sign-in. Run the command again to get a new one.")]
    CodeExpired,
    #[error("account service omitted the expected token kind")]
    MissingExpectedToken,
    #[error("the account service returned an invalid deletion sign-in reply")]
    InvalidDeletionCompletion,
    #[error("account service returned more than one token kind")]
    AmbiguousTokenResponse,
    #[error("link authorization does not match the prepared handle or selected method")]
    BindingMismatch,
    #[error("account service returned an unsafe browser URL")]
    UnsafeBrowserUrl,
    #[error("account service returned a malformed signed token")]
    MalformedToken,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lost_poll_is_repeated_before_its_kept_result_expires() {
        for (sent_ago, expected) in [(0, 30), (29, 30), (30, 29), (45, 14), (59, 0), (90, 0)] {
            assert_eq!(
                wait_after_lost_poll(30, Duration::from_secs(sent_ago)),
                expected
            );
        }
        assert_eq!(wait_after_lost_poll(5, Duration::from_secs(10)), 5);
    }

    #[test]
    fn poll_wait_never_exceeds_the_local_interval_limit_or_remaining_deadline() {
        let now = Instant::now();
        let deadline = ceremony_deadline(now, u64::MAX).unwrap();
        assert_eq!(deadline.duration_since(now), MAX_CEREMONY);
        assert_eq!(
            poll_delay(now, deadline, u64::MAX).unwrap(),
            Duration::from_secs(30)
        );
        let just_before = deadline - Duration::from_millis(12);
        assert_eq!(
            poll_delay(just_before, deadline, 900).unwrap(),
            Duration::from_millis(12)
        );
        assert!(matches!(
            poll_delay(deadline, deadline, 1),
            Err(FlowError::Expired)
        ));
    }

    #[test]
    fn terminal_line_read_is_bounded_even_without_a_newline() {
        let line = b" 12345678\r\n";
        assert_eq!(
            read_prompt_line(line.as_slice()).unwrap().as_str(),
            "12345678"
        );
        let input = vec![b'x'; MAX_TERMINAL_LINE as usize + 1];
        assert!(matches!(
            read_prompt_line(input.as_slice()),
            Err(FlowError::InputTooLong)
        ));
    }

    #[test]
    fn browser_pause_is_tty_only_and_no_browser_never_prompts() {
        assert!(should_pause_before_browser(false, true));
        assert!(!should_pause_before_browser(true, true));
        assert!(!should_pause_before_browser(false, false));
        assert!(!should_pause_before_browser(true, false));
    }

    #[test]
    fn browser_urls_are_origin_and_shape_pinned_before_display() {
        let client = AccountClient::new("https://account.cortexkit.io").unwrap();
        assert!(validate_browser_url(
            "https://github.com/login/device",
            BrowserTarget::Device(LoginMethod::Github),
            &client,
            None,
        )
        .is_ok());
        assert!(validate_browser_url(
            "https://github.com@login.attacker.test/login/device",
            BrowserTarget::Device(LoginMethod::Github),
            &client,
            None,
        )
        .is_err());
        assert!(validate_browser_url(
            "https://account.cortexkit.io/login/passkey#prepared-handle",
            BrowserTarget::Passkey,
            &client,
            Some("prepared-handle"),
        )
        .is_ok());
        assert!(validate_browser_url(
            "https://account.cortexkit.io.attacker.test/login/passkey#prepared-handle",
            BrowserTarget::Passkey,
            &client,
            Some("prepared-handle"),
        )
        .is_err());
        assert!(validate_browser_url(
            "https://account.cortexkit.io/login/passkey#wrong-handle",
            BrowserTarget::Passkey,
            &client,
            Some("prepared-handle"),
        )
        .is_err());
    }
}
