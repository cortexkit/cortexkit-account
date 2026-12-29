//! `ck account login --pair --json --signed-in`: adds an account's first computer with the
//! sign-in the person just finished in the app that started this program, without a second
//! one in the browser.
//!
//! The app writes that sign-in as one line to stdin, because a command line can be read by
//! other programs. It is kept only in memory. The account service gives the same
//! credentials for it as for a finished browser sign-in, and `pair_login.rs` goes on from
//! there. An account that has or had a computer refuses it with `not_first_computer`;
//! the caller then signs in with the browser.

use std::{
    io::Read,
    sync::mpsc,
    time::{Duration, Instant},
};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{
    client::{AccountClient, ClientError},
    machine::{self, Completed, ConfirmedEnrollment, Error},
};

const ROUTE: &str = "/v1/machine/enroll/first";
const MAX_LINE_BYTES: usize = 16 * 1024;
const LINE_TIMEOUT: Duration = Duration::from_secs(10);
/// The service accepts a sign-in context for five minutes. This program counts them from
/// reading the line, because the context itself is opaque here.
const SIGN_IN_LIFETIME: Duration = Duration::from_secs(5 * 60);
/// With less time than this left, a new request would likely reach the service too late.
const LEAST_TIME_FOR_ANOTHER_KEY: Duration = Duration::from_secs(30);
/// The waits before the up to three repeats of a request whose reply was lost.
const RETRY_WAITS: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

/// The refusal codes of `POST /v1/machine/enroll/first` that this version knows, as
/// documented by the account service for that route. Each is shown under the service's
/// own code; every other code is shown as `service_refused`. `account_deleted` and
/// `account_deletion_pending` are missing because every route reports them the same way.
/// `not_first_computer` is documented for the route, and a run handles it by going on in
/// the browser with the same key. `key_retired` and `enrolled_elsewhere` are missing
/// because the service says them only at the registration that follows, after the key
/// has signed.
pub const KNOWN_REFUSALS: [&str; 12] = [
    "account_check_unavailable",
    "account_not_active",
    "approval_unavailable",
    "auth_failed",
    "exchange_disabled",
    "invalid_platform",
    "invalid_request",
    "label_invalid",
    "not_first_computer",
    "rate_limited",
    "sequence_exhausted",
    "signin_context_required",
];

/// The service's own code of a refusal by the route, if this version knows it.
pub fn known_refusal(error: &ClientError) -> Option<&'static str> {
    let code = match error {
        ClientError::Api { code, .. } => code.as_str(),
        ClientError::RateLimited(_) => "rate_limited",
        _ => return None,
    };
    KNOWN_REFUSALS.into_iter().find(|known| *known == code)
}

#[derive(Debug, thiserror::Error)]
pub enum InputError {
    #[error("No sign-in arrived from the app within 10 seconds. Start again in the app.")]
    Missing,
    #[error("The sign-in from the app could not be read, so nothing was sent. Update the app and ck account, then start again in the app.")]
    Invalid,
    #[error(transparent)]
    OtherAccount(Error),
}

/// The sign-in an app hands over.
pub struct AppSignIn {
    account: String,
    account_jwt: Zeroizing<String>,
    signin_context: Zeroizing<String>,
    read_at: Instant,
    /// Extra age added to `read_at` by tests that need an older sign-in without waiting.
    extra_age: Duration,
}

impl std::fmt::Debug for AppSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppSignIn([redacted])")
    }
}

impl AppSignIn {
    /// Reads the app's line from stdin and checks that its token belongs to the account
    /// it names. The app may keep stdin open; what follows the line is not read on purpose.
    pub fn from_stdin() -> Result<Self, InputError> {
        let line = line_within(stdin_file().map_err(|_| InputError::Invalid)?, LINE_TIMEOUT)?;
        let sign_in = Self::parse(&line)?;
        #[cfg(feature = "test-seam")]
        let sign_in = match std::env::var("CK_ACCOUNT_TEST_SIGN_IN_AGE_SECONDS") {
            Ok(seconds) => sign_in.aged(Duration::from_secs(
                seconds.parse().expect("sign-in age in seconds"),
            )),
            Err(_) => sign_in,
        };
        Ok(sign_in)
    }

    fn parse(line: &[u8]) -> Result<Self, InputError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Line {
            account: String,
            #[serde(deserialize_with = "crate::client::secret")]
            account_jwt: Zeroizing<String>,
            #[serde(deserialize_with = "crate::client::secret")]
            signin_context: Zeroizing<String>,
        }
        // The derived reader would also take an array of the three values.
        if line.trim_ascii_start().first() != Some(&b'{') {
            return Err(InputError::Invalid);
        }
        // The parser's own error can quote the input, so it is not passed on.
        let line: Line = serde_json::from_slice(line).map_err(|_| InputError::Invalid)?;
        machine::ulid(&line.account).map_err(|_| InputError::Invalid)?;
        let actual = token_account(&line.account_jwt).map_err(|_| InputError::Invalid)?;
        if actual != line.account {
            return Err(InputError::OtherAccount(Error::AccountMismatch {
                expected: line.account,
                actual,
            }));
        }
        Ok(Self {
            account: line.account,
            account_jwt: line.account_jwt,
            signin_context: line.signin_context,
            read_at: Instant::now(),
            extra_age: Duration::ZERO,
        })
    }

    /// Parses one stdin line in tests without reading the test process's stdin.
    #[cfg(feature = "test-seam")]
    pub fn from_line(line: &[u8]) -> Result<Self, InputError> {
        Self::parse(line)
    }

    /// A copy of this sign-in that counts as `age` older than it was when read.
    #[cfg(feature = "test-seam")]
    pub fn aged(mut self, age: Duration) -> Self {
        self.extra_age = age;
        self
    }

    fn age(&self) -> Duration {
        self.read_at.elapsed().saturating_add(self.extra_age)
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    /// Whether enough of the sign-in's lifetime is left to ask again with another key.
    pub fn lasts_for_another_key(&self) -> bool {
        time_left(self.age()) >= LEAST_TIME_FOR_ANOTHER_KEY
    }

    /// Stop waiting for the local helper with the same reserve as for another key.
    pub(crate) fn deadline_for_another_key(&self) -> Instant {
        self.read_at
            + (SIGN_IN_LIFETIME - LEAST_TIME_FOR_ANOTHER_KEY).saturating_sub(self.extra_age)
    }

    /// Asks the service to let this computer join as the account's first one. A request
    /// without a usable answer is repeated unchanged, because the service answers the same
    /// key again as long as nothing is registered. A 503's `Retry-After` sets the wait
    /// before the repeat, if at least 30 seconds of the sign-in remain after that wait.
    pub async fn join(
        &self,
        client: &AccountClient,
        public: &str,
        label: &str,
    ) -> Result<ConfirmedEnrollment, FirstError> {
        self.join_waiting(client, public, label, tokio::time::sleep)
            .await
    }

    /// `join` with the wait before each repeat supplied by the caller, so a test can
    /// check the delays without sleeping for them.
    #[cfg(feature = "test-seam")]
    pub async fn join_with_wait<W, F>(
        &self,
        client: &AccountClient,
        public: &str,
        label: &str,
        wait: W,
    ) -> Result<ConfirmedEnrollment, FirstError>
    where
        W: Fn(Duration) -> F,
        F: std::future::Future<Output = ()>,
    {
        self.join_waiting(client, public, label, wait).await
    }

    async fn join_waiting<W, F>(
        &self,
        client: &AccountClient,
        public: &str,
        label: &str,
        wait: W,
    ) -> Result<ConfirmedEnrollment, FirstError>
    where
        W: Fn(Duration) -> F,
        F: std::future::Future<Output = ()>,
    {
        let body = serde_json::json!({
            "signin_context": self.signin_context.as_str(),
            "ed25519_pubkey_hex": public,
            "label": label,
            "platform": machine::build_platform(),
        });
        let mut retries = 0_usize;
        let completed: Completed = loop {
            let error = match client
                .machine_request(
                    reqwest::Method::POST,
                    ROUTE,
                    Some(&body),
                    Some(&self.account_jwt),
                    None,
                )
                .await
            {
                Ok(completed) => break completed,
                Err(error) => error,
            };
            let (status, retry_after) = match &error {
                ClientError::Api { status, pause, .. } => {
                    (Some(*status), pause.map(|pause| pause.0))
                }
                _ => (None, None),
            };
            let error = match error {
                ClientError::Api {
                    status: reqwest::StatusCode::TOO_MANY_REQUESTS,
                    code,
                    ..
                } if code == "rate_limited" => ClientError::RateLimited(retry_after),
                error => error,
            };
            if !may_be_lost(&error) || retries >= RETRY_WAITS.len() {
                return Err(FirstError::Service(error));
            }
            let delay = match (status, retry_after) {
                (Some(status), Some(seconds))
                    if status == reqwest::StatusCode::SERVICE_UNAVAILABLE =>
                {
                    let delay = Duration::from_secs(seconds);
                    match retry_after_delay(self.age(), delay) {
                        Some(delay) => delay,
                        None => return Err(FirstError::Service(error)),
                    }
                }
                _ => {
                    let fixed = RETRY_WAITS[retries];
                    if time_left(self.age()) <= fixed {
                        return Err(FirstError::Service(error));
                    }
                    fixed
                }
            };
            retries += 1;
            wait(delay).await;
        };
        Ok(ConfirmedEnrollment::for_account(
            self.account.clone(),
            completed,
        )?)
    }
}

/// Keeps an answer of the route apart from every other failure, because only the route's
/// refusals are shown under the service's own code.
#[derive(Debug, thiserror::Error)]
pub enum FirstError {
    #[error(transparent)]
    Service(ClientError),
    #[error(transparent)]
    Reply(#[from] Error),
}

fn time_left(age: Duration) -> Duration {
    SIGN_IN_LIFETIME.saturating_sub(age)
}

/// How long to wait before repeating a 503 that carried `Retry-After`, or `None` to end
/// with the refusal instead: a repeat is only worth sending when at least 30 seconds of
/// the sign-in are still left after the wait.
fn retry_after_delay(age: Duration, retry_after: Duration) -> Option<Duration> {
    (time_left(age.saturating_add(retry_after)) >= LEAST_TIME_FOR_ANOTHER_KEY)
        .then_some(retry_after)
}

fn may_be_lost(error: &ClientError) -> bool {
    matches!(error, ClientError::Transport(_))
        || matches!(error, ClientError::Api { status, .. } if status.is_server_error())
}

/// The account an account token belongs to. As in the service, either claim names it, and
/// two that differ make the token invalid.
pub(crate) fn token_account(jwt: &str) -> Result<String, Error> {
    // The token goes into a request header, which takes no other characters.
    if !jwt.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(Error::Invalid);
    }
    let claims = machine::jwt_claims(jwt)?;
    let named = ["account_id", "sub"]
        .into_iter()
        .filter_map(|claim| claims.get(claim))
        .map(|value| value.as_str().ok_or(Error::Invalid))
        .collect::<Result<Vec<_>, _>>()?;
    let account = *named.first().ok_or(Error::Invalid)?;
    if named.iter().any(|other| *other != account) {
        return Err(Error::Invalid);
    }
    machine::ulid(account)?;
    Ok(account.into())
}

/// Stdin without the standard library's buffer, which would keep a copy of the secrets.
fn stdin_file() -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    let stdin = std::os::fd::AsFd::as_fd(&std::io::stdin()).try_clone_to_owned()?;
    #[cfg(windows)]
    let stdin =
        std::os::windows::io::AsHandle::as_handle(&std::io::stdin()).try_clone_to_owned()?;
    Ok(stdin.into())
}

/// Reads on a thread of its own, because a read from a pipe can't be given a time limit on
/// every platform. After the limit the program ends, and the thread with it.
fn line_within(
    input: impl Read + Send + 'static,
    limit: Duration,
) -> Result<Zeroizing<Vec<u8>>, InputError> {
    let (send, line) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(read_line(input));
    });
    match line.recv_timeout(limit) {
        Ok(line) => line.ok_or(InputError::Invalid),
        Err(_) => Err(InputError::Missing),
    }
}

/// The input up to its first newline or its end, or nothing if that is too long.
fn read_line(mut input: impl Read) -> Option<Zeroizing<Vec<u8>>> {
    // Never grown, so that no copy of the secrets is left behind in freed memory.
    let mut line = Zeroizing::new(vec![0; MAX_LINE_BYTES + 1]);
    let mut len = 0;
    while len < line.len() {
        let count = match input.read(&mut line[len..]) {
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        let newline = line[len..len + count]
            .iter()
            .position(|byte| *byte == b'\n');
        if count == 0 || newline.is_some() {
            line.truncate(len + newline.unwrap_or(0));
            return Some(line);
        }
        len += count;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use serde_json::json;

    const ACCOUNT: &str = "01K00000000000000000000F02";

    fn token(claims: &serde_json::Value) -> String {
        format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims.to_string()))
    }

    #[test]
    fn a_line_may_have_16_kib_and_needs_no_newline_at_the_end_of_the_input() {
        let longest = vec![b'a'; MAX_LINE_BYTES];
        for (input, read) in [
            (longest.clone(), Some(longest.clone())),
            ([&longest[..], b"\nmore"].concat(), Some(longest.clone())),
            ([&longest[..], b"a\n"].concat(), None),
            (b"one\r\ntwo\n".to_vec(), Some(b"one\r".to_vec())),
            (vec![], Some(vec![])),
        ] {
            assert_eq!(read_line(&input[..]).map(|line| line.to_vec()), read);
        }
    }

    #[test]
    fn a_token_names_its_account_in_either_claim_and_never_two() {
        let other = "01K00000000000000000000F99";
        for (claims, valid) in [
            (json!({"account_id": ACCOUNT, "sub": ACCOUNT}), true),
            (json!({"account_id": ACCOUNT}), true),
            (json!({"sub": ACCOUNT}), true),
            (json!({"account_id": ACCOUNT, "sub": other}), false),
            (json!({"account_id": ACCOUNT, "sub": null}), false),
            (json!({"sub": "somebody"}), false),
            (json!({}), false),
        ] {
            assert_eq!(token_account(&token(&claims)).is_ok(), valid, "{claims}");
        }
    }

    #[test]
    fn the_sign_in_never_shows_its_secrets() {
        let jwt = token(&json!({"sub": ACCOUNT}));
        let line =
            json!({"account": ACCOUNT, "account_jwt": jwt, "signin_context": "secret.context"});
        let sign_in = AppSignIn::parse(line.to_string().as_bytes()).unwrap();
        assert_eq!(format!("{sign_in:?}"), "AppSignIn([redacted])");
        let mut unknown = line;
        unknown[&jwt] = json!("secret.context");
        let error = AppSignIn::parse(unknown.to_string().as_bytes()).unwrap_err();
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(
                !text.contains(&jwt) && !text.contains("secret.context"),
                "{text}"
            );
        }
    }

    #[test]
    fn another_key_needs_30_seconds_of_the_sign_ins_five_minutes() {
        let left = |age| time_left(Duration::from_secs(age)) >= LEAST_TIME_FOR_ANOTHER_KEY;
        assert!(left(270));
        assert!(!left(271));
        assert!(!left(3600));
    }

    #[test]
    fn a_retry_after_wait_needs_30_seconds_left_after_it() {
        let secs = Duration::from_secs;
        assert_eq!(retry_after_delay(secs(0), secs(270)), Some(secs(270)));
        assert_eq!(retry_after_delay(secs(0), secs(271)), None);
        assert_eq!(retry_after_delay(secs(240), secs(30)), Some(secs(30)));
        assert_eq!(retry_after_delay(secs(240), secs(31)), None);
        assert_eq!(retry_after_delay(secs(275), secs(1)), None);
        assert_eq!(retry_after_delay(secs(3600), secs(1)), None);
    }

    #[test]
    fn every_known_refusal_has_a_sentence() {
        for code in KNOWN_REFUSALS {
            let sentence = crate::client::refusal_text(code).unwrap_or_else(|| panic!("{code}"));
            assert!(
                !sentence.is_empty() && sentence.ends_with('.'),
                "{code}: {sentence}"
            );
        }
    }

    #[test]
    fn known_refusals_are_exactly_the_contract_tables_codes_minus_account_lifecycle() {
        // Every code the account service documents for `POST /v1/machine/enroll/first`
        // except `account_deleted` and `account_deletion_pending`, which every route
        // reports the same way.
        let expected = [
            "account_check_unavailable",
            "account_not_active",
            "approval_unavailable",
            "auth_failed",
            "exchange_disabled",
            "invalid_platform",
            "invalid_request",
            "label_invalid",
            "not_first_computer",
            "rate_limited",
            "sequence_exhausted",
            "signin_context_required",
        ];
        assert_eq!(KNOWN_REFUSALS, expected);
        for gone in [
            "account_deleted",
            "account_deletion_pending",
            "authentication_unavailable",
            "enrollment_conflict",
            "enrollment_cooldown",
            "fresh_login_required",
            "invalid_label",
            "key_already_enrolled",
            "key_limit",
        ] {
            assert!(!KNOWN_REFUSALS.contains(&gone), "{gone}");
        }
    }
}
