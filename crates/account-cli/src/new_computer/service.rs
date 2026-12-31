//! The account service's routes for a computer that is added with a code. The five messages of the
//! exchange are opaque here: this computer's Connected Devices writes and reads them.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand_core::{OsRng, RngCore};
use reqwest::{Method, StatusCode};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use zeroize::Zeroizing;

use super::clock::Clock;
use crate::{
    client::{AccountClient, ClientError},
    device_scalar::decimal_value,
    machine,
    pair_login::{PairError, Rendezvous},
};

/// How long the second address call may take. The code never waits for it.
const OTHER_PROTOCOL_TIME: Duration = Duration::from_secs(2);

/// What names a request, and what proves that it's this computer's own.
#[derive(Clone)]
pub(super) struct Keys {
    pub(super) request: String,
    pub(super) bearer: Zeroizing<String>,
}

impl Keys {
    pub(super) fn new() -> Self {
        // A test that repeats a recorded run of the service needs the recorded id and bearer.
        #[cfg(feature = "test-seam")]
        if let Ok(drawn) = std::env::var("CK_ACCOUNT_TEST_ADD_KEYS") {
            let (request, bearer) = drawn.split_once(' ').expect("an id and a bearer");
            return Self {
                request: request.into(),
                bearer: Zeroizing::new(bearer.into()),
            };
        }
        let mut secret = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(&mut *secret);
        Self {
            request: machine::request_id(),
            bearer: Zeroizing::new(URL_SAFE_NO_PAD.encode(*secret)),
        }
    }
}

pub(super) struct Opened {
    pub(super) find: String,
    pub(super) expires_at_ms: u64,
    /// The service's side of the connection, which tells IPv4 from IPv6.
    remote: Option<IpAddr>,
}

pub(super) struct View {
    pub(super) state: String,
    messages: Vec<Message>,
    pub(super) add: Option<Approved>,
}

#[derive(Deserialize)]
struct Message {
    n: u8,
    #[serde(deserialize_with = "opaque")]
    body: Zeroizing<String>,
}

impl View {
    pub(super) fn message(&mut self, n: u8) -> Option<Zeroizing<String>> {
        let at = self.messages.iter().position(|message| message.n == n)?;
        Some(self.messages.swap_remove(at).body)
    }
}

/// The approval. The two credentials are missing while this computer has to wait.
pub(super) struct Approved {
    pub(super) account: String,
    /// For showing only.
    pub(super) account_name: Option<String>,
    pub(super) works_at_ms: u64,
    pub(super) credentials: Option<machine::Completed>,
}

pub(super) fn opaque<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

/// The JSON of something secret. With enough room from the start, growing leaves no part of it in
/// memory.
pub(super) fn secret_json(value: &impl Serialize) -> Result<Zeroizing<Vec<u8>>, machine::Error> {
    let mut json = Zeroizing::new(Vec::with_capacity(crate::secret_file::MAX_STATE_BYTES));
    serde_json::to_writer(&mut *json, value).map_err(|_| machine::Error::Invalid)?;
    Ok(json)
}

pub(super) struct Adds<'a> {
    client: AccountClient,
    clock: &'a Clock,
}

impl<'a> Adds<'a> {
    /// `origin` comes from Connected Devices or from this computer's own file. It can't send the
    /// secrets of the request anywhere but to the account service.
    pub(super) fn new(origin: &str, clock: &'a Clock) -> Result<Self, PairError> {
        Ok(Self {
            client: Rendezvous::new(origin)?.into_client(),
            clock,
        })
    }

    async fn send(
        client: &AccountClient,
        #[allow(unused_variables)] clock: Option<&Clock>,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        bearer: Option<&str>,
    ) -> Result<(Zeroizing<Vec<u8>>, Option<IpAddr>), ClientError> {
        let reply = client.add_request(method, path, body, bearer).await?;
        #[cfg(feature = "test-seam")]
        if let Some(clock) = clock {
            clock.pass(reply.passed);
        }
        Ok((reply.body, reply.remote.map(|remote| remote.ip())))
    }

    async fn ask<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        bearer: Option<&str>,
    ) -> Result<(T, Option<IpAddr>), ClientError> {
        let (reply, remote) =
            Self::send(&self.client, Some(self.clock), method, path, body, bearer).await?;
        let reply = serde_json::from_slice(&reply).map_err(ClientError::MalformedResponse)?;
        Ok((reply, remote))
    }

    /// Makes the request. A lost answer is asked for again with the same bytes, up to `repeats`
    /// times.
    pub(super) async fn open(
        &self,
        keys: &Keys,
        m0: &str,
        repeats: u32,
    ) -> Result<Opened, ClientError> {
        #[derive(Serialize)]
        struct Body<'a> {
            request_id: &'a str,
            secret_sha256: String,
            m0: &'a str,
        }
        #[derive(Deserialize)]
        struct Reply {
            request_id: String,
            find: String,
            expires_at_ms: String,
        }
        let invalid = || ClientError::InvalidCredential;
        let secret = Zeroizing::new(machine::raw_secret(&keys.bearer).map_err(|_| invalid())?);
        let body = secret_json(&Body {
            request_id: &keys.request,
            secret_sha256: machine::hash(&*secret),
            m0,
        })
        .map_err(|_| invalid())?;
        let mut tries = 0;
        let (reply, remote) = loop {
            let sent = self
                .ask::<Reply>(Method::POST, "/v1/adds", Some(&body), None)
                .await;
            match sent {
                Err(error) if is_lost(&error) && tries < repeats => {
                    self.clock.sleep(pause(tries)).await;
                    tries += 1;
                }
                sent => break sent?,
            }
        };
        let expires_at_ms = decimal_value("expires_at_ms", &reply.expires_at_ms);
        match expires_at_ms {
            Ok(expires_at_ms)
                if reply.request_id == keys.request
                    && reply.find.len() == 4
                    && reply.find.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                Ok(Opened {
                    find: reply.find,
                    expires_at_ms,
                    remote,
                })
            }
            _ => Err(invalid()),
        }
    }

    /// Lets the service see this computer's other address, too, if it has IPv4 and IPv6. The
    /// approving device can come with either, and then counts as near. Nothing depends on it, so
    /// nobody waits for it.
    pub(super) fn show_other_address(&self, keys: &Keys, opened: &Opened) {
        let other = match opened.remote {
            Some(IpAddr::V4(_)) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            Some(IpAddr::V6(_)) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            None => return,
        };
        let Ok(client) = self.client.bound_to(other) else {
            return;
        };
        let keys = keys.clone();
        tokio::spawn(async move {
            let path = format!("/v1/adds/{}/address", keys.request);
            let call = Self::send(&client, None, Method::POST, &path, None, Some(&keys.bearer));
            let _ = tokio::time::timeout(OTHER_PROTOCOL_TIME, call).await;
        });
    }

    /// What the other side sent after message `after`, or what changed within `wait_s` seconds.
    pub(super) async fn read(
        &self,
        keys: &Keys,
        after: u8,
        wait_s: u64,
    ) -> Result<View, ClientError> {
        #[derive(Deserialize)]
        struct Reply {
            request_id: String,
            state: String,
            #[serde(default)]
            messages: Vec<Message>,
            #[serde(default)]
            add: Option<Add>,
        }
        #[derive(Deserialize)]
        struct Add {
            account: String,
            #[serde(default)]
            account_name: Option<String>,
            works_at_ms: String,
            #[serde(default, deserialize_with = "crate::client::optional_secret")]
            enrollment_authorization: Option<Zeroizing<String>>,
            #[serde(default, deserialize_with = "crate::client::optional_secret")]
            attestation: Option<Zeroizing<String>>,
        }
        let mut path = format!("/v1/adds/{}?after={after}", keys.request);
        if wait_s > 0 {
            path.push_str(&format!("&wait_s={wait_s}"));
        }
        let (reply, _) = self
            .ask::<Reply>(Method::GET, &path, None, Some(&keys.bearer))
            .await?;
        let invalid = || ClientError::InvalidCredential;
        if reply.request_id != keys.request {
            return Err(invalid());
        }
        let add = match reply.add {
            Some(add) => {
                machine::ulid(&add.account).map_err(|_| invalid())?;
                Some(Approved {
                    account: add.account,
                    account_name: add
                        .account_name
                        .map(|name| crate::display::text(&name, 254))
                        .filter(|name| !name.trim().is_empty()),
                    works_at_ms: decimal_value("works_at_ms", &add.works_at_ms)
                        .map_err(|_| invalid())?,
                    credentials: add.enrollment_authorization.zip(add.attestation).map(
                        |(authorization, attestation)| machine::Completed {
                            authorization,
                            attestation,
                        },
                    ),
                })
            }
            None if reply.state == "approved" => return Err(invalid()),
            None => None,
        };
        Ok(View {
            state: reply.state,
            messages: reply.messages,
            add,
        })
    }

    pub(super) async fn send_message(
        &self,
        keys: &Keys,
        n: u8,
        message: &str,
    ) -> Result<(), ClientError> {
        #[derive(Serialize)]
        struct Body<'a> {
            n: u8,
            body: &'a str,
        }
        let body =
            secret_json(&Body { n, body: message }).map_err(|_| ClientError::InvalidCredential)?;
        let path = format!("/v1/adds/{}/messages", keys.request);
        let bearer = Some(keys.bearer.as_str());
        Self::send(
            &self.client,
            Some(self.clock),
            Method::POST,
            &path,
            Some(&body),
            bearer,
        )
        .await
        .map(|_| ())
    }

    /// Ends the request. The service also forgets it by itself, so nothing waits for long here.
    /// True means that the service said so: it ended the request, or didn't have it any more.
    pub(super) async fn withdraw(&self, keys: &Keys) -> bool {
        let path = format!("/v1/adds/{}", keys.request);
        let bearer = Some(keys.bearer.as_str());
        for tries in 0..3 {
            let sent = Self::send(
                &self.client,
                Some(self.clock),
                Method::DELETE,
                &path,
                None,
                bearer,
            )
            .await;
            match sent {
                Err(error) if is_lost(&error) => self.clock.sleep(pause(tries)).await,
                Ok(_) => return true,
                Err(error) => return is_gone(&error),
            }
        }
        false
    }
}

/// Whether nobody knows what became of the request, so that the same bytes have to be sent again.
pub(super) fn is_lost(error: &ClientError) -> bool {
    match error {
        ClientError::Transport(_) | ClientError::MalformedResponse(_) => true,
        ClientError::Api { status, code, .. } => status.is_server_error() && code == "http_error",
        _ => false,
    }
}

/// Whether the service doesn't have the request any more.
pub(super) fn is_gone(error: &ClientError) -> bool {
    matches!(error, ClientError::Api { status: StatusCode::NOT_FOUND, code, .. }
        if code == "add_not_found")
}

pub(super) fn is_conflict(error: &ClientError) -> bool {
    matches!(error, ClientError::Api { status: StatusCode::CONFLICT, code, .. }
        if code == "add_conflict")
}

/// Whether the service doesn't know these routes, or not for this account.
pub(super) fn is_unknown(error: &ClientError) -> bool {
    matches!(error, ClientError::Api { status: StatusCode::NOT_FOUND, code, .. }
        if code == "not_found")
}

/// When to ask again after a failure that can pass by itself.
pub(super) fn again_after(error: &ClientError, tries: u32) -> Option<Duration> {
    if is_lost(error) {
        return Some(pause(tries));
    }
    error
        .retry_read_after(pause(tries).as_secs())
        .map(|seconds| Duration::from_secs(seconds.clamp(1, 10 * 60)))
}

pub(super) fn pause(tries: u32) -> Duration {
    Duration::from_secs(1 << tries.min(4))
}
