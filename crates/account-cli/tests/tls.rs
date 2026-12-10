#[path = "support/platform.rs"]
mod platform;

#[cfg(feature = "test-seam")]
use std::{
    process::{Command, Stdio},
    time::Duration,
};

#[cfg(feature = "test-seam")]
use rustls::{server::Acceptor, NamedGroup};
#[cfg(feature = "test-seam")]
use tokio::{net::TcpListener, time::timeout};

const INSTALL_AWS_LC: &str =
    "let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();";

#[test]
fn main_installs_aws_lc_before_any_other_statement() {
    let (_, body) = include_str!("../src/main.rs")
        .split_once("async fn main() {")
        .expect("ck-account main function");
    assert!(body.trim_start().starts_with(INSTALL_AWS_LC));
}

#[test]
fn account_client_installs_aws_lc_even_without_main() {
    let source = include_str!("../src/client.rs");
    let (_, body) = source
        .split_once("pub fn new(base: &str) -> Result<Self, ClientError> {")
        .expect("AccountClient constructor");
    assert!(body.trim_start().starts_with("install_tls_provider();"));

    let (_, helper) = source
        .split_once("fn install_tls_provider() {")
        .expect("provider setup helper");
    let (helper, _) = helper.split_once("\n}").expect("end of provider helper");
    assert!(helper.contains(INSTALL_AWS_LC));
}

#[cfg(feature = "test-seam")]
#[tokio::test]
async fn cli_client_hello_prefers_hybrid_and_offers_classical_x25519() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("https://{}", listener.local_addr().unwrap());
    let dir = platform::tempdir();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            &base_url,
            "--no-browser",
            "human-token",
            "--output",
        ])
        .arg(dir.path().join("token"))
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Read the CLI's actual ClientHello without completing the handshake or needing a certificate.
    let hello = async move {
        let (stream, _) = timeout(Duration::from_secs(10), listener.accept()).await??;
        let mut stream = stream.into_std()?;
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut acceptor = Acceptor::default();
        loop {
            if acceptor.read_tls(&mut stream)? == 0 {
                return Err("connection closed before ClientHello".into());
            }
            if let Some(hello) = acceptor.accept().map_err(|(error, _)| error)? {
                return Ok::<_, Box<dyn std::error::Error>>(hello);
            }
        }
    }
    .await;
    let _ = child.kill();
    let output = child.wait_with_output().unwrap();
    let hello = hello.unwrap_or_else(|error| {
        panic!(
            "could not read ClientHello: {error}; ck-account stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let groups = hello.client_hello().named_groups().expect("named groups");
    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
    assert!(groups.contains(&NamedGroup::X25519), "groups: {groups:?}");
}

#[test]
fn http_client_rejects_urls_with_userinfo() {
    use cortexkit_account_cli::client::{AccountClient, ClientError};

    for base in [
        "https://name@cortexkit.io",
        "https://:password@cortexkit.io",
        "https://@cortexkit.io",
    ] {
        assert!(matches!(
            AccountClient::new(base),
            Err(ClientError::BaseUrlHasUserinfo)
        ));
    }
}

#[cfg(feature = "test-seam")]
#[tokio::test]
async fn loopback_http_bypasses_ambient_proxies() {
    let account = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let account_url = format!("http://{}", account.local_addr().unwrap());
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let dir = platform::tempdir();
    let mut child = Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args([
            "--base-url",
            &account_url,
            "--no-browser",
            "human-token",
            "--output",
        ])
        .arg(dir.path().join("token"))
        .env("HTTP_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env_remove("REQUEST_METHOD")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let routed_to_account = timeout(Duration::from_secs(10), async {
        tokio::select! {
            direct = account.accept() => direct.map(|_| true),
            proxied = proxy.accept() => proxied.map(|_| false),
        }
    })
    .await;
    let _ = child.kill();
    let output = child.wait_with_output().unwrap();
    assert!(
        matches!(routed_to_account, Ok(Ok(true))),
        "{routed_to_account:?}: {output:?}"
    );
}
