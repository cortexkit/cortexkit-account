//! Plexus's local relay status is separate from the account service's socket view.
//! Only this module decodes the consumer's reply; unavailable status is non-fatal.

use std::{path::Path, time::Duration};

use serde::{Deserialize, Deserializer, Serialize};
use subc_control::{ClientControlRequest, ClientControlResponse};
use subc_protocol::{frame::Frame, BindIdentity, Flags, FrameType, Priority, RouteTarget};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::net::TcpStream;

use crate::relay::{SavedConnection, Source as RelaySource};

const TIMEOUT: Duration = Duration::from_secs(3);

/// Ask once as an operator, with one deadline covering connection and both replies. Read
/// the selected socket rather than using the GitHub socket for both sources.
pub async fn status_for_source(source: &str) -> Status {
    let Some(source) = RelaySource::parse(source) else {
        return Status::unavailable(UnavailableReason::RequestFailed);
    };
    status_at_for_source(None, TIMEOUT, source).await
}

/// What Service Connections says about the credential it read from the vault.
pub async fn saved_connection(source: &str) -> SavedConnection {
    let status = status_for_source(source).await;
    if status.credential_refused() {
        SavedConnection::Refused
    } else if status.events_arrive() {
        SavedConnection::Works
    } else {
        SavedConnection::Unknown
    }
}

#[cfg(test)]
async fn status_at(path: Option<&Path>, timeout: Duration) -> Status {
    status_at_for_source(path, timeout, RelaySource::Github).await
}

async fn status_at_for_source(
    path: Option<&Path>,
    timeout: Duration,
    source: RelaySource,
) -> Status {
    match tokio::time::timeout(timeout, ask(path, source)).await {
        Ok(Ok(status)) => status,
        Ok(Err(reason)) => Status::unavailable(reason),
        Err(_) => Status::unavailable(UnavailableReason::TimedOut),
    }
}

async fn ask(path: Option<&Path>, source: RelaySource) -> Result<Status, UnavailableReason> {
    let discovered =
        connection_file::discover(path).map_err(|_| UnavailableReason::BusUnreachable)?;
    let mut stream = None;
    for endpoint in &discovered.info.endpoints {
        if let Ok(connected) = TcpStream::connect((endpoint.host.as_str(), endpoint.port)).await {
            stream = Some(connected);
            break;
        }
    }
    let mut stream = stream.ok_or(UnavailableReason::BusUnreachable)?;
    authenticate_client(&mut stream, &discovered.info, TIMEOUT)
        .await
        .map_err(|_| UnavailableReason::BusUnreachable)?;
    let root = std::env::current_dir().map_err(|_| UnavailableReason::RequestFailed)?;
    let open = ClientControlRequest::RouteOpen {
        target: RouteTarget::ManagementSurface {
            module_id: "plexus".into(),
        },
        identity: BindIdentity::new(root, "ck-account", "relay-status"),
        // Leave the module launch identity unset so the bus treats this operator
        // as a direct caller, not as a module named by inherited environment variables.
        consumer_identity: None,
        consumer_capabilities: None,
        role_versions: None,
        admission_facts: None,
        scope: None,
    };
    let opened = exchange(
        &mut stream,
        0,
        0,
        1,
        serde_json::to_vec(&open).map_err(|_| UnavailableReason::RequestFailed)?,
    )
    .await?;
    if opened.header.ty == FrameType::Error {
        return Ok(error_body(&opened.body));
    }
    let response = serde_json::from_slice::<ClientControlResponse>(&opened.body)
        .map_err(|_| UnavailableReason::Unreadable)?;
    let ClientControlResponse::RouteOpen {
        route_channel,
        route_epoch,
    } = response
    else {
        return Err(UnavailableReason::Unreadable);
    };
    if route_channel == 0 || route_epoch == 0 {
        return Err(UnavailableReason::Unreadable);
    }
    let reply = exchange(
        &mut stream,
        route_channel,
        route_epoch,
        2,
        br#"{"method":"relay.status","params":{}}"#.to_vec(),
    )
    .await?;
    Ok(if reply.header.ty == FrameType::Error {
        error_body(&reply.body)
    } else {
        serde_json::from_slice(&reply.body)
            .map(|value| decode_source(value, source))
            .unwrap_or_else(|_| Status::unavailable(UnavailableReason::Unreadable))
    })
}

async fn exchange(
    stream: &mut TcpStream,
    channel: u16,
    epoch: u32,
    corr: u64,
    body: Vec<u8>,
) -> Result<Frame, UnavailableReason> {
    let request = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, true),
        channel,
        epoch,
        corr,
        body,
    )
    .map_err(|_| UnavailableReason::RequestFailed)?;
    write_frame(stream, &request)
        .await
        .map_err(|_| UnavailableReason::RequestFailed)?;
    loop {
        let reply = read_frame(stream)
            .await
            .map_err(|_| UnavailableReason::RequestFailed)?
            .ok_or(UnavailableReason::RequestFailed)?;
        if reply.header.channel == channel
            && reply.header.epoch == epoch
            && reply.header.corr == corr
            && matches!(reply.header.ty, FrameType::Response | FrameType::Error)
        {
            return Ok(reply);
        }
    }
}

fn error_body(body: &[u8]) -> Status {
    serde_json::from_slice(body)
        .map(decode_error)
        .unwrap_or_else(|_| Status::unavailable(UnavailableReason::Unreadable))
}

#[derive(Debug, Serialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum Status {
    Reported {
        source: String,
        state: String,
        last_event_at: Option<String>,
        /// Plexus sends `null` while connected; a sentence is only needed when something
        /// is wrong.
        message: Option<String>,
    },
    Unavailable {
        reason: UnavailableReason,
        message: String,
    },
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableReason {
    BusUnreachable,
    NotRunning,
    Starting,
    UnknownMethod,
    TimedOut,
    Unreadable,
    RequestFailed,
}

impl Status {
    fn unavailable(reason: UnavailableReason) -> Self {
        let why = match reason {
            UnavailableReason::BusUnreachable => "the local bus could not be reached",
            UnavailableReason::NotRunning => "Plexus is not running",
            UnavailableReason::Starting => "Plexus is starting or restarting",
            UnavailableReason::UnknownMethod => "Plexus doesn't report relay status yet",
            UnavailableReason::TimedOut => "Plexus did not answer in time",
            UnavailableReason::Unreadable => "Plexus sent an unreadable status",
            UnavailableReason::RequestFailed => "the local bus could not complete the request",
        };
        Self::Unavailable {
            reason,
            message: format!("Plexus status isn't available: {why}"),
        }
    }

    fn reports(&self, name: &str) -> bool {
        matches!(self, Self::Reported { state, .. } if state == name)
    }

    /// Whether GitHub events reach the person: this computer watches GitHub, or it stands by
    /// because another of their computers does.
    pub(crate) fn events_arrive(&self) -> bool {
        self.reports("connected") || self.reports("not_home")
    }

    pub(crate) fn another_computer_watches(&self) -> bool {
        self.reports("not_home") || self.attention().as_deref() == Some(SUPERSEDED)
    }

    pub(crate) fn credential_refused(&self) -> bool {
        self.reports("credential_rejected")
    }

    pub(crate) fn attention(&self) -> Option<String> {
        match self {
            Self::Reported { message, .. } => message.clone(),
            _ => None,
        }
    }

    /// The summary already contains attention messages, so only add extra detail here.
    pub fn detail_line(&self) -> Option<String> {
        match self {
            Self::Reported {
                state,
                last_event_at,
                ..
            } if state == "connected" => Some(format!(
                "Plexus: connected (last event {})",
                last_event_at.as_deref().unwrap_or("not recorded")
            )),
            Self::Unavailable { message, .. } => Some(message.clone()),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
struct Reply {
    result: RelayStatus,
}

#[derive(Deserialize)]
struct RelayStatus {
    sources: Vec<Source>,
}

#[derive(Deserialize)]
struct Source {
    source: String,
    state: String,
    #[serde(deserialize_with = "required_nullable")]
    last_event_at: Option<String>,
    // Required but nullable: live Plexus sends `"message": null` while connected.
    #[serde(deserialize_with = "required_nullable_text")]
    message: Option<String>,
}

fn required_nullable_text<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
}

fn required_nullable<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let timestamp = Option::<String>::deserialize(d)?;
    if timestamp.as_deref().is_some_and(|s| !rfc3339(s)) {
        return Err(serde::de::Error::custom("invalid RFC 3339 timestamp"));
    }
    Ok(timestamp)
}

// Plexus permits RFC 3339 offsets and arbitrary fractional precision, unlike the
// account service's fixed UTC millisecond timestamps. Keep the original for display.
fn rfc3339(text: &str) -> bool {
    let b = text.as_bytes();
    if !text.is_ascii() || b.len() < 20 {
        return false;
    }
    let number = |start: usize, end: usize| -> Option<u32> {
        b.get(start..end)?.iter().try_fold(0, |n, c| {
            c.is_ascii_digit().then(|| n * 10 + u32::from(c - b'0'))
        })
    };
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(0, 4),
        number(5, 7),
        number(8, 10),
        number(11, 13),
        number(14, 16),
        number(17, 19),
    ) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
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
    if !(1..=12).contains(&month)
        || day == 0
        || day > days[month as usize - 1]
        || hour > 23
        || minute > 59
        || second > 60
    {
        return false;
    }
    let zone = if matches!(b.last(), Some(b'Z' | b'z')) {
        b.len() - 1
    } else {
        let start = b.len() - 6;
        if start < 19
            || !matches!(b[start], b'+' | b'-')
            || b[start + 3] != b':'
            || !number(start + 1, start + 3).is_some_and(|n| n <= 23)
            || !number(start + 4, start + 6).is_some_and(|n| n <= 59)
        {
            return false;
        }
        start
    };
    zone == 19 || (zone > 20 && b[19] == b'.' && b[20..zone].iter().all(u8::is_ascii_digit))
}

#[cfg(test)]
fn decode(value: serde_json::Value) -> Status {
    decode_source(value, RelaySource::Github)
}

// Older Plexus versions signal a superseded connection with a sentence rather than a separate
// state. Only that exact sentence is recognized.
const SUPERSEDED: &str =
    "The relay was superseded by another machine also acting as connector home.";

fn decode_source(value: serde_json::Value, source: RelaySource) -> Status {
    if let Some(error) = value.get("error") {
        return decode_error(error.clone());
    }
    let Ok(reply) = serde_json::from_value::<Reply>(value) else {
        return Status::unavailable(UnavailableReason::Unreadable);
    };
    let mut sources = reply
        .result
        .sources
        .into_iter()
        .filter(|s| s.source == source.as_str());
    let Some(source) = sources.next() else {
        // Plexus lists github-apps only after it finds `relay:github-apps`, so a
        // missing entry means it has no credential yet. The github entry is always
        // listed, so its absence still means the reply is malformed.
        return match source {
            RelaySource::GithubApps => Status::Reported {
                source: source.as_str().into(),
                state: "no_credential".into(),
                last_event_at: None,
                message: Some("Plexus has not found its GitHub Apps relay credential yet.".into()),
            },
            RelaySource::Github => Status::unavailable(UnavailableReason::Unreadable),
        };
    };
    if sources.next().is_some() {
        return Status::unavailable(UnavailableReason::Unreadable);
    }
    if source.state.is_empty() {
        return Status::unavailable(UnavailableReason::Unreadable);
    }
    let (state, message) = match source.state.as_str() {
        "connected" => (
            "connected",
            (source.message.as_deref() == Some(SUPERSEDED)).then_some(SUPERSEDED),
        ),
        "reconnecting" => ("reconnecting", Some("Plexus is reconnecting to the relay.")),
        "not_home" => ("not_home", Some("This machine is not the relay home.")),
        "no_credential" => ("no_credential", Some("No relay credential is available.")),
        "credential_rejected" => (
            "credential_rejected",
            Some("The relay rejected the credential."),
        ),
        "source_not_served" => (
            "source_not_served",
            Some("Plexus does not serve this relay source on this machine."),
        ),
        _ => (
            "unknown",
            Some("Plexus reported an unrecognized relay state."),
        ),
    };
    Status::Reported {
        source: source.source,
        state: state.into(),
        last_event_at: source.last_event_at,
        message: message.map(str::to_owned),
    }
}

fn decode_error(value: serde_json::Value) -> Status {
    let Ok(error) = serde_json::from_value::<subc_protocol::ErrorBody>(value) else {
        return Status::unavailable(UnavailableReason::Unreadable);
    };
    let reason = match error.code.as_str() {
        "unknown_method" | "method_not_found" => UnavailableReason::UnknownMethod,
        subc_protocol::error_codes::UNKNOWN_MODULE
        | subc_protocol::error_codes::TARGET_UNAVAILABLE
        | subc_protocol::error_codes::MODULE_REMOVED => UnavailableReason::NotRunning,
        subc_protocol::error_codes::MODULE_WARMING
        | subc_protocol::error_codes::MODULE_RELOADING => UnavailableReason::Starting,
        subc_protocol::error_codes::MODULE_TIMEOUT => UnavailableReason::TimedOut,
        _ => UnavailableReason::RequestFailed,
    };
    Status::unavailable(reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    async fn stand_in(
        reply: &'static str,
        ty: FrameType,
        stall: Option<&'static str>,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        tokio::task::JoinHandle<()>,
    ) {
        use subc_transport::connection_file::{ConnectionInfo, Endpoint, SCHEMA_VERSION};
        let scratch = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/scratch");
        std::fs::create_dir_all(&scratch).unwrap();
        let dir = crate::test_support::private_tempdir_in(&scratch.canonicalize().unwrap());
        // The fixture carries an authentication key, even when the scratch volume
        // gives new directories a broadly inherited Windows ACL.
        #[cfg(windows)]
        subc_os::windows_acl::create_private_dir(dir.path()).unwrap();
        let path = dir.path().join("test.connection");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let info = ConnectionInfo {
            schema: SCHEMA_VERSION,
            wire_version: Some(subc_protocol::PROTOCOL_VERSION),
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: vec![7; 32],
            daemon_id: [8; 16],
            pid: std::process::id(),
            daemon_ver: "test".into(),
        };
        connection_file::write_atomic(&path, &info).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            if stall == Some("auth") {
                std::future::pending::<()>().await;
            }
            subc_transport::authenticate_server(
                &mut stream,
                &info.key,
                &info.daemon_id,
                &info.daemon_ver,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
            let open = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!((open.header.channel, open.header.epoch), (0, 0));
            let body: Value = serde_json::from_slice(&open.body).unwrap();
            assert_eq!(body["op"], "route.open");
            assert_eq!(
                body["target"],
                json!({"kind":"management_surface","module_id":"plexus"})
            );
            assert!(
                body.get("consumer_identity").is_none(),
                "operators must bind as Direct"
            );
            if stall == Some("open") {
                std::future::pending::<()>().await;
            }
            let opened = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Interactive, true),
                0,
                0,
                open.header.corr,
                br#"{"op":"route.open","route_channel":7,"route_epoch":11}"#.to_vec(),
            )
            .unwrap();
            write_frame(&mut stream, &opened).await.unwrap();
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!((request.header.channel, request.header.epoch), (7, 11));
            assert_eq!(
                serde_json::from_slice::<Value>(&request.body).unwrap(),
                json!({"method":"relay.status","params":{}})
            );
            if stall == Some("reply") {
                std::future::pending::<()>().await;
            }
            let stale = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Interactive, true),
                7,
                10,
                request.header.corr,
                br#"{"result":{"sources":[]}}"#.to_vec(),
            )
            .unwrap();
            write_frame(&mut stream, &stale).await.unwrap();
            let response = Frame::build(
                ty,
                Flags::new(false, Priority::Interactive, true),
                7,
                11,
                request.header.corr,
                reply.as_bytes().to_vec(),
            )
            .unwrap();
            write_frame(&mut stream, &response).await.unwrap();
            assert!(
                read_frame(&mut stream).await.unwrap().is_none(),
                "only one status request is allowed"
            );
        });
        (dir, path, server)
    }

    #[tokio::test]
    async fn stand_in_bus_receives_one_direct_management_request() {
        let (_dir, path, server) = stand_in(r#"{"result":{"sources":[{"source":"github","state":"connected","last_event_at":"2026-10-08T21:00:00Z","message":"Events flow."}]}}"#, FrameType::Response, None).await;
        let status = status_at(Some(&path), Duration::from_secs(2)).await;
        assert_eq!(
            status.detail_line().as_deref(),
            Some("Plexus: connected (last event 2026-10-08T21:00:00Z)")
        );
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn stand_in_bus_unknown_method_is_nonfatal() {
        let (_dir, path, server) = stand_in(
            r#"{"code":"unknown_method","message":"Unknown method relay.status"}"#,
            FrameType::Error,
            None,
        )
        .await;
        assert!(matches!(
            status_at(Some(&path), Duration::from_secs(2)).await,
            Status::Unavailable {
                reason: UnavailableReason::UnknownMethod,
                ..
            }
        ));
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn deadline_covers_auth_route_open_and_status_reply() {
        for phase in ["auth", "open", "reply"] {
            let (_dir, path, server) = stand_in("", FrameType::Response, Some(phase)).await;
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                status_at(Some(&path), Duration::from_millis(80)),
            )
            .await
            .unwrap();
            assert!(
                matches!(
                    result,
                    Status::Unavailable {
                        reason: UnavailableReason::TimedOut,
                        ..
                    }
                ),
                "{phase}"
            );
            server.abort();
            assert!(server.await.unwrap_err().is_cancelled());
        }
    }

    #[tokio::test]
    async fn unreachable_bus_is_nonfatal() {
        let status = status_at(Some(Path::new("target/scratch/absent.connection")), TIMEOUT).await;
        assert_eq!(
            status.detail_line().as_deref(),
            Some("Plexus status isn't available: the local bus could not be reached")
        );
    }

    fn sample(text: &str) -> Status {
        decode(serde_json::from_str(text).unwrap())
    }

    #[test]
    fn github_apps_uses_its_own_socket_not_the_github_socket() {
        let reply = serde_json::json!({"result":{"sources":[
            {"source":"github","state":"connected","last_event_at":null,"message":null},
            {"source":"github-apps","state":"no_credential","last_event_at":null,"message":"No Apps credential"}
        ]}});
        assert!(decode(reply.clone()).reports("connected"));
        let apps = decode_source(reply, RelaySource::GithubApps);
        assert_eq!(
            apps.attention().as_deref(),
            Some("No relay credential is available.")
        );
    }

    #[test]
    fn absent_github_apps_entry_means_plexus_has_no_credential_yet() {
        // Plexus lists the github-apps source only once it has found its credential.
        let reply = serde_json::json!({"result":{"sources":[
            {"source":"github","state":"connected","last_event_at":null,"message":null}
        ]}});
        let apps = decode_source(reply.clone(), RelaySource::GithubApps);
        assert!(!apps.reports("connected"));
        assert_eq!(
            apps.attention().as_deref(),
            Some("Plexus has not found its GitHub Apps relay credential yet.")
        );
        // The github entry is always listed, so its absence stays unreadable.
        let without_github = serde_json::json!({"result":{"sources":[]}});
        assert!(matches!(
            decode(without_github),
            Status::Unavailable {
                reason: UnavailableReason::Unreadable,
                ..
            }
        ));
    }

    #[test]
    fn connected_literal_retains_last_event_and_json_fields() {
        let status = sample(
            r#"{"result":{"sources":[{"source":"github","state":"connected","last_event_at":"2026-10-08T21:00:00.123+02:00","message":null,"future":true}]}}"#,
        );
        assert!(status.reports("connected"));
        assert_eq!(
            status.detail_line().as_deref(),
            Some("Plexus: connected (last event 2026-10-08T21:00:00.123+02:00)")
        );
        assert_eq!(
            serde_json::to_value(status).unwrap(),
            json!({
                "availability":"reported", "source":"github", "state":"connected",
                "last_event_at":"2026-10-08T21:00:00.123+02:00", "message":null
            })
        );
    }

    /// The exact reply live Plexus sent on 2026-10-24: a connected source carries
    /// `"message": null`. Treating that as unreadable hid a working relay.
    #[test]
    fn live_connected_reply_with_null_message_is_connected() {
        let status = sample(
            r#"{"result":{"sources":[{"last_event_at":"2026-10-24T09:49:24.806Z","message":null,"source":"github","state":"connected"}]}}"#,
        );
        assert!(status.reports("connected"));
        assert_eq!(status.attention(), None);
        assert_eq!(
            status.detail_line().as_deref(),
            Some("Plexus: connected (last event 2026-10-24T09:49:24.806Z)")
        );
        assert_eq!(
            serde_json::to_value(status).unwrap()["message"],
            Value::Null
        );
    }

    #[test]
    fn connected_but_superseded_means_that_another_computer_watches() {
        let status = sample(
            r#"{"result":{"sources":[{"source":"github","state":"connected","last_event_at":null,"message":"The relay was superseded by another machine also acting as connector home."}]}}"#,
        );
        assert_eq!(
            status.attention().as_deref(),
            Some("The relay was superseded by another machine also acting as connector home.")
        );
        assert!(status.events_arrive() && status.another_computer_watches());
    }

    #[test]
    fn problem_state_without_a_sentence_still_names_the_state() {
        let status = sample(
            r#"{"result":{"sources":[{"source":"github","state":"credential_rejected","last_event_at":null,"message":null}]}}"#,
        );
        assert_eq!(
            status.attention().as_deref(),
            Some("The relay rejected the credential.")
        );
    }

    #[test]
    fn each_non_connected_literal_uses_local_guidance() {
        for (text, state, message) in [
            (
                r#"{"result":{"sources":[{"source":"github","state":"reconnecting","last_event_at":null,"message":"Plexus is reconnecting to the relay."}]}}"#,
                "reconnecting",
                "Plexus is reconnecting to the relay.",
            ),
            (
                r#"{"result":{"sources":[{"source":"github","state":"not_home","last_event_at":null,"message":"This machine is not the relay home."}]}}"#,
                "not_home",
                "This machine is not the relay home.",
            ),
            (
                r#"{"result":{"sources":[{"source":"github","state":"no_credential","last_event_at":null,"message":"No relay credential is available."}]}}"#,
                "no_credential",
                "No relay credential is available.",
            ),
            (
                r#"{"result":{"sources":[{"source":"github","state":"credential_rejected","last_event_at":null,"message":"The relay rejected the credential."}]}}"#,
                "credential_rejected",
                "The relay rejected the credential.",
            ),
            (
                r#"{"result":{"sources":[{"source":"github","state":"source_not_served","last_event_at":null,"message":"Plexus does not serve GitHub on this machine."}]}}"#,
                "source_not_served",
                "Plexus does not serve this relay source on this machine.",
            ),
        ] {
            let status = sample(text);
            assert!(!status.reports("connected"), "{state}");
            assert_eq!(status.attention().as_deref(), Some(message), "{state}");
            assert_eq!(serde_json::to_value(status).unwrap()["state"], state);
        }
    }

    #[test]
    fn unknown_state_has_fixed_public_reason_without_failing() {
        let status = sample(
            r#"{"result":{"sources":[{"source":"github","state":"waiting_for_home","last_event_at":null,"message":"The home machine is starting."}]}}"#,
        );
        assert_eq!(
            status.attention().as_deref(),
            Some("Plexus reported an unrecognized relay state.")
        );
        assert_eq!(serde_json::to_value(status).unwrap()["state"], "unknown");
    }

    #[tokio::test]
    async fn relay_defense_plexus_does_not_echo_unknown_states_or_sentences() {
        let reply = r#"{"result":{"sources":[{"source":"github","state":"future\u001b[2J","last_event_at":null,"message":"remote\u001b[2J\u0007"}]}}"#;
        let (_dir, path, server) = stand_in(reply, FrameType::Response, None).await;
        let status = status_at(Some(&path), TIMEOUT).await;
        server.await.unwrap();
        assert_eq!(
            status.attention().as_deref(),
            Some("Plexus reported an unrecognized relay state.")
        );
        let value = serde_json::to_value(status).unwrap();
        assert_eq!(value["state"], "unknown");
        assert_eq!(
            value["message"],
            "Plexus reported an unrecognized relay state."
        );
    }

    #[test]
    fn missing_required_fields_are_unreadable() {
        for text in [
            r#"{}"#,
            r#"{"result":{}}"#,
            r#"{"result":{"sources":[{"state":"connected","last_event_at":null,"message":"Events flow."}]}}"#,
            r#"{"result":{"sources":[{"source":"github","last_event_at":null,"message":"Events flow."}]}}"#,
            r#"{"result":{"sources":[{"source":"github","state":"connected","message":"Events flow."}]}}"#,
            r#"{"result":{"sources":[{"source":"github","state":"connected","last_event_at":null}]}}"#,
        ] {
            assert!(
                matches!(
                    sample(text),
                    Status::Unavailable {
                        reason: UnavailableReason::Unreadable,
                        ..
                    }
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn unknown_method_literal_is_a_nonfatal_upgrade_hint() {
        let status = sample(
            r#"{"error":{"code":"unknown_method","message":"Unknown method: relay.status"}}"#,
        );
        assert_eq!(
            status.detail_line().as_deref(),
            Some("Plexus status isn't available: Plexus doesn't report relay status yet")
        );
        assert!(matches!(
            status,
            Status::Unavailable {
                reason: UnavailableReason::UnknownMethod,
                ..
            }
        ));
    }

    #[test]
    fn unavailable_module_errors_explain_why_in_user_terms() {
        for (text, line) in [
            (
                r#"{"code":"unknown_module","message":"not registered"}"#,
                "Plexus status isn't available: Plexus is not running",
            ),
            (
                r#"{"code":"module_reloading","message":"draining"}"#,
                "Plexus status isn't available: Plexus is starting or restarting",
            ),
            (
                r#"{"code":"module_timeout","message":"deadline"}"#,
                "Plexus status isn't available: Plexus did not answer in time",
            ),
        ] {
            assert_eq!(
                error_body(text.as_bytes()).detail_line().as_deref(),
                Some(line)
            );
        }
    }

    #[test]
    fn malformed_fields_and_ambiguous_sources_are_unreadable() {
        let valid: Value = serde_json::from_str(r#"{"result":{"sources":[{"source":"github","state":"connected","last_event_at":null,"message":"Events flow."}]}}"#).unwrap();
        for (field, value) in [
            ("source", json!(1)),
            ("state", json!(null)),
            ("last_event_at", json!(false)),
            ("last_event_at", json!("yesterday")),
            ("message", json!([])),
        ] {
            let mut reply = valid.clone();
            reply["result"]["sources"][0][field] = value;
            assert!(
                matches!(
                    decode(reply),
                    Status::Unavailable {
                        reason: UnavailableReason::Unreadable,
                        ..
                    }
                ),
                "{field}"
            );
        }
        for text in [
            r#"{"result":{"sources":[]}}"#,
            r#"{"result":{"sources":[{"source":"other","state":"connected","last_event_at":null,"message":"Events flow."}]}}"#,
            r#"{"result":{"sources":[{"source":"github","state":"connected","last_event_at":null,"message":"Events flow."},{"source":"github","state":"connected","last_event_at":null,"message":"Events flow."}]}}"#,
        ] {
            assert!(matches!(
                sample(text),
                Status::Unavailable {
                    reason: UnavailableReason::Unreadable,
                    ..
                }
            ));
        }
    }

    #[test]
    fn rfc3339_calendar_offsets_and_fractional_seconds() {
        for text in [
            "2024-02-29T23:59:59Z",
            "2026-10-08t21:00:00z",
            "2026-10-08T21:00:00.123456789-07:00",
            "2026-10-08T21:00:00+00:00",
        ] {
            assert!(rfc3339(text), "{text}");
        }
        for text in [
            "2026-02-29T00:00:00Z",
            "2026-10-08T24:00:00Z",
            "2026-10-08T21:00:00.Z",
            "2026-10-08T21:00:00+24:00",
            "2026-10-08T21:00:00+00:60",
            "2026-10-08T21:00:00",
            "é026-10-08T21:00:00Z",
        ] {
            assert!(!rfc3339(text), "{text}");
        }
    }

    #[test]
    fn plexus_sentences_stay_on_one_plain_line() {
        let status = sample("{\"result\":{\"sources\":[{\"source\":\"github\",\"state\":\"reconnecting\",\"last_event_at\":null,\"message\":\"Retrying\\nsoon \u{2014} please wait.\"}]}}");
        assert_eq!(
            status.attention().as_deref(),
            Some("Plexus is reconnecting to the relay.")
        );
    }
}
