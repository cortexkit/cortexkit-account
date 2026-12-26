//! One GitHub connection serves all computers of a person: the vault brings the credential to
//! each of them, and Service Connections has its read access built in.

use super::{connect_json_stream as cli, *};
use std::path::Path;
use subc_protocol::{frame::Frame, Flags, FrameType, Priority};
use subc_transport::{
    connection_file::{self, ConnectionInfo, Endpoint, SCHEMA_VERSION},
    read_frame, write_frame,
};

const ADD_REPOSITORIES_LINE: &str = "To connect another GitHub account or an organization, run `ck account relay connect github --add-repositories`.\n";

/// The vault holds the credential, nobody made a grant by hand, and Service Connections
/// declares its read access.
fn vault_with_declared_access(h: &Harness) {
    fs::write(
        h.dir.path().join("vault.json"),
        json!({"present": true, "grant": false, "fail_put": false, "declared": true}).to_string(),
    )
    .unwrap();
}

/// Answers one question about the relay the way Service Connections does over the local bus.
pub(super) fn service_connections(
    dir: &Path,
    state: &'static str,
) -> (PathBuf, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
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
    let path = dir.join("service.connection");
    connection_file::write_atomic(&path, &info).unwrap();
    let answer = async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(30), listener.accept())
            .await
            .expect("Service Connections was never asked")
            .unwrap();
        subc_transport::authenticate_server(
            &mut stream,
            &info.key,
            &info.daemon_id,
            &info.daemon_ver,
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        let opened = json!({"op": "route.open", "route_channel": 7, "route_epoch": 11});
        let status = json!({"result": {"sources": [
            {"source": "github", "state": state, "last_event_at": null, "message": null}
        ]}});
        for (channel, epoch, reply) in [(0, 0, opened), (7, 11, status)] {
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(
                (request.header.channel, request.header.epoch),
                (channel, epoch)
            );
            let reply = Frame::build(
                FrameType::Response,
                Flags::new(false, Priority::Interactive, true),
                channel,
                epoch,
                request.header.corr,
                reply.to_string().into_bytes(),
            )
            .unwrap();
            write_frame(&mut stream, &reply).await.unwrap();
        }
    };
    let server = thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(answer);
    });
    (path, server)
}

#[tokio::test]
async fn declared_read_access_counts_and_gets_no_grant_beside_it() {
    let mut h = Harness::new(vec![
        step("GET", "/status", 200, status(&[ID], true, true)),
        step("GET", "/status", 200, status(&[ID], true, true)),
        step("GET", "/status", 200, status(&[ID], true, true)),
        revoke(ID),
    ]);
    h.record(ID);
    vault_with_declared_access(&h);
    let relay = h.relay();
    let status = relay.status("github", |_| {}).await.unwrap();
    assert!(status.plexus_grant);
    assert_eq!(status.message, "GitHub: connected (3 repositories)");
    let outcome = relay
        .connect("github", ConnectOptions::default(), |_| {})
        .await
        .unwrap();
    assert!(matches!(outcome.state, ConnectionState::AlreadyConnected));
    assert!(!h.log().contains("auth grant "), "{}", h.log());
    // There is no grant made by hand that disconnect could take back.
    relay.disconnect("github", |_| {}).await.unwrap();
    assert!(!h.log().contains("auth revoke-grant"), "{}", h.log());
    assert!(h.log().contains("auth remove"));
    h.finish();
}

#[tokio::test]
async fn status_on_a_second_computer_is_connected_through_the_synced_credential() {
    let mut remote = status(&[], true, true);
    remote["credentials"] = json!([child("first_computer_child", Some("first_computer"), None)]);
    let mut h = Harness::new(vec![step("GET", "/status", 200, remote)]);
    vault_with_declared_access(&h);
    let mut lines = Vec::new();
    let outcome = h
        .relay()
        .status("github", |event| lines.push(format!("{event:?}")))
        .await
        .unwrap();
    assert_eq!(outcome.message, "GitHub: connected (3 repositories)");
    assert!(outcome.credential_present && !outcome.credential_recorded);
    assert!(lines[0].contains("made by another of your computers"));
    h.finish();
}

/// The relay's list still shows a live credential of this computer, so only Service Connections
/// can tell that the one in the vault is refused.
#[test]
fn connect_replaces_a_saved_credential_that_the_relay_refuses() {
    for json in [false, true] {
        let mut h = Harness::new(vec![
            step("GET", "/status", 200, status(&[OLD], true, true)),
            mint(),
            revoke(OLD),
        ]);
        h.vault(true, true, false);
        let state_home = cli::cli_state_home(&h, true);
        write_journal(
            &state_home.join("cortexkit/account"),
            &json!({"sources":{"github":{"current":OLD,"ids":[OLD]}}}),
        );
        let (service, asked) = service_connections(h.dir.path(), "credential_rejected");
        let args: &[&str] = if json { &["--json"] } else { &[] };
        let mut command = cli::connect_command(&h, &state_home, "github", args);
        command.env("SUBC_CONNECTION_FILE", service);
        let run = cli::run_text(command);
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        asked.join().unwrap();
        if json {
            let lines: Vec<Value> = run
                .stdout
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(lines.len(), 2, "{}", run.stdout);
            assert_eq!(lines[0], json!({"event": "saving"}));
            assert_eq!(lines[1]["state"], "connected");
        } else {
            assert_eq!(
                run.stdout,
                "Saving this machine's relay credential in the vault...\n\
                 Connected GitHub: example-org (3 repositories)\n"
            );
        }
        let journal: Value = serde_json::from_slice(
            &fs::read(state_home.join("cortexkit/account/relay.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(journal["sources"]["github"]["current"], ID);
        assert!(h.log().contains("--replace"));
        h.finish();
    }
}

/// An account has room for a few credentials only, so a computer that shares a working one
/// doesn't make its own.
#[test]
fn connect_on_a_second_computer_keeps_the_connection_that_works() {
    let mut remote = status(&[], true, true);
    remote["credentials"] = json!([child("first_computer_child", Some("first_computer"), None)]);
    for state in ["connected", "not_home"] {
        let mut h = Harness::new(vec![step("GET", "/status", 200, remote.clone())]);
        vault_with_declared_access(&h);
        let state_home = cli::cli_state_home(&h, true);
        let (service, asked) = service_connections(h.dir.path(), state);
        let mut command = cli::connect_command(&h, &state_home, "github", &[]);
        command.env("SUBC_CONNECTION_FILE", service);
        let run = cli::run_text(command);
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        asked.join().unwrap();
        assert!(
            run.stdout.starts_with("Already connected GitHub"),
            "{}",
            run.stdout
        );
        assert!(!h.log().contains("auth put"), "{}", h.log());
        h.finish();
    }
}

#[test]
fn an_existing_connection_names_the_way_to_another_github_account_only_in_text() {
    for (source, json, expected) in [
        (
            "github",
            false,
            format!("Already connected GitHub: example-org (3 repositories)\n{ADD_REPOSITORIES_LINE}"),
        ),
        (
            GITHUB_APPS,
            false,
            "Already connected GitHub Apps\n".to_owned(),
        ),
        (
            "github",
            true,
            "{\"event\":\"done\",\"installations\":[{\"account_login\":\"example-org\",\"installation_id\":123,\"repository_count\":3}],\"repositories\":3,\"state\":\"already_connected\"}\n".to_owned(),
        ),
    ] {
        let reply = if source == "github" {
            step("GET", "/status", 200, status(&[ID], true, true))
        } else {
            github_apps_case("status-with-credential", ID)
        };
        let mut h = Harness::new_for_source(source, vec![reply]);
        h.vault(true, true, false);
        let state_home = cli::cli_state_home(&h, true);
        write_journal(
            &state_home.join("cortexkit/account"),
            &json!({"sources":{source:{"current":ID,"ids":[ID]}}}),
        );
        let args: &[&str] = if json { &["--json"] } else { &[] };
        let run = cli::run_text(cli::connect_command(&h, &state_home, source, args));
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        assert_eq!(run.stdout, expected);
        h.finish();
    }
}
