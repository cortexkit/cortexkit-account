//! Read the account saved by Connected Devices without collecting a join approval.

use std::time::Duration;

use serde::Deserialize;
use subc_control::{ClientControlRequest, ClientControlResponse};
use subc_protocol::{
    frame::Frame, BindIdentity, ErrorBody, Flags, FrameType, Priority, RouteTarget,
};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::net::TcpStream;

const TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) enum Account {
    Joined(String),
    SignedOut,
    Deleted,
    InvalidCredential,
}

pub(crate) async fn read() -> Option<Account> {
    tokio::time::timeout(TIMEOUT, ask()).await.ok().flatten()
}

async fn ask() -> Option<Account> {
    let discovered = connection_file::discover(None).ok()?;
    let mut stream = None;
    for endpoint in &discovered.info.endpoints {
        if let Ok(connected) = TcpStream::connect((endpoint.host.as_str(), endpoint.port)).await {
            stream = Some(connected);
            break;
        }
    }
    let mut stream = stream?;
    authenticate_client(&mut stream, &discovered.info, TIMEOUT)
        .await
        .ok()?;
    let open = ClientControlRequest::RouteOpen {
        target: RouteTarget::ManagementSurface {
            module_id: "callosum".into(),
        },
        identity: BindIdentity::new(std::env::current_dir().ok()?, "ck-account", "status"),
        // The account read is for this local caller, not for an inherited module identity.
        consumer_identity: None,
        consumer_capabilities: None,
        role_versions: None,
        admission_facts: None,
        scope: None,
    };
    let reply = exchange(&mut stream, 0, 0, 1, serde_json::to_vec(&open).ok()?).await?;
    if reply.header.ty != FrameType::Response {
        return None;
    }
    let ClientControlResponse::RouteOpen {
        route_channel,
        route_epoch,
    } = serde_json::from_slice(&reply.body).ok()?
    else {
        return None;
    };
    if route_channel == 0 || route_epoch == 0 {
        return None;
    }
    let reply = exchange(
        &mut stream,
        route_channel,
        route_epoch,
        2,
        br#"{"method":"callosum.account_read","params":{}}"#.to_vec(),
    )
    .await?;
    decode(reply.header.ty, &reply.body)
}

async fn exchange(
    stream: &mut TcpStream,
    channel: u16,
    epoch: u32,
    corr: u64,
    body: Vec<u8>,
) -> Option<Frame> {
    let request = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, true),
        channel,
        epoch,
        corr,
        body,
    )
    .ok()?;
    write_frame(stream, &request).await.ok()?;
    loop {
        let reply = read_frame(stream).await.ok()??;
        if reply.header.channel == channel
            && reply.header.epoch == epoch
            && reply.header.corr == corr
            && matches!(reply.header.ty, FrameType::Response | FrameType::Error)
        {
            return Some(reply);
        }
    }
}

fn decode(kind: FrameType, body: &[u8]) -> Option<Account> {
    #[derive(Deserialize)]
    struct SavedAccount {
        account_id: String,
    }

    match kind {
        FrameType::Response => {
            let saved: SavedAccount = serde_json::from_slice(body).ok()?;
            crate::machine::ulid(&saved.account_id).ok()?;
            Some(Account::Joined(saved.account_id))
        }
        FrameType::Error => {
            let error: ErrorBody = serde_json::from_slice(body).ok()?;
            match error.code.as_str() {
                "not_enrolled" => Some(Account::SignedOut),
                "credential_invalid" => Some(Account::InvalidCredential),
                "account_deleted" => {
                    let id = error.detail.as_ref()?.get("account_id")?.as_str()?;
                    crate::machine::ulid(id).ok()?;
                    Some(Account::Deleted)
                }
                _ => None,
            }
        }
        _ => None,
    }
}
