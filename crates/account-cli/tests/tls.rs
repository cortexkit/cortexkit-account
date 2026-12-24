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

#[cfg(feature = "test-seam")]
mod tls_fixture {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        path::{Path, PathBuf},
        process::{Command, Stdio},
        sync::{mpsc, Arc},
        time::{Duration, Instant},
    };

    use rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
        ServerConfig, ServerConnection,
    };
    use tokio::time::timeout;

    pub struct ServerObservation {
        pub handshake_finished: bool,
        pub app_bytes: usize,
        pub request_bytes: Vec<u8>,
    }

    fn server_config() -> Arc<ServerConfig> {
        let certs = vec![
            CertificateDer::from(include_bytes!("fixtures/tls/leaf.der").to_vec()),
            CertificateDer::from(include_bytes!("fixtures/tls/ca.der").to_vec()),
        ];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("fixtures/tls/server-key-pkcs8.der").to_vec(),
        ));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }

    fn accept_until(listener: &TcpListener, deadline: Instant) -> Option<TcpStream> {
        listener.set_nonblocking(true).unwrap();
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    return Some(stream);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn flush(conn: &mut ServerConnection, stream: &mut TcpStream) {
        while conn.wants_write() {
            match conn.write_tls(stream) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }

    pub fn spawn_tls_server(
        listener: TcpListener,
        reply: Option<(&'static str, &'static str)>,
    ) -> mpsc::Receiver<ServerObservation> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut observation = ServerObservation {
                handshake_finished: false,
                app_bytes: 0,
                request_bytes: Vec::new(),
            };
            let Some(mut stream) = accept_until(&listener, deadline) else {
                let _ = tx.send(observation);
                return;
            };
            stream
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut conn = ServerConnection::new(server_config()).unwrap();
            let mut replied = false;
            while Instant::now() < deadline {
                flush(&mut conn, &mut stream);
                let mut buf = [0u8; 4096];
                while let Ok(n) = conn.reader().read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    observation.app_bytes += n;
                    if observation.request_bytes.len() < 8192 {
                        observation.request_bytes.extend_from_slice(&buf[..n]);
                    }
                }
                if let Some((status, body)) = reply {
                    let complete_head = observation
                        .request_bytes
                        .windows(4)
                        .any(|window| window == b"\r\n\r\n");
                    if !replied && complete_head && !conn.is_handshaking() {
                        let response = format!(
                            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        if conn.writer().write_all(response.as_bytes()).is_err() {
                            break;
                        }
                        conn.send_close_notify();
                        flush(&mut conn, &mut stream);
                        replied = true;
                        observation.handshake_finished = !conn.is_handshaking();
                        break;
                    }
                }
                match conn.read_tls(&mut stream) {
                    Ok(0) => break,
                    Ok(_) => {
                        if conn.process_new_packets().is_err() {
                            flush(&mut conn, &mut stream);
                            break;
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
            if !replied {
                observation.handshake_finished = !conn.is_handshaking();
            }
            let _ = tx.send(observation);
        });
        rx
    }

    pub fn spawn_drop_server(listener: TcpListener) -> mpsc::Receiver<()> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            if let Some(stream) = accept_until(&listener, Instant::now() + Duration::from_secs(10))
            {
                drop(stream);
            }
            let _ = tx.send(());
        });
        rx
    }

    pub async fn run_human_token(
        dir: &Path,
        base_url: &str,
        ssl_cert_file: Option<PathBuf>,
    ) -> std::process::Output {
        let output_path = dir.join("token");
        let dir = dir.to_path_buf();
        let base_url = base_url.to_string();
        let task = tokio::task::spawn_blocking(move || {
            let mut command = Command::new(env!("CARGO_BIN_EXE_ck-account"));
            command
                .args([
                    "--base-url",
                    &base_url,
                    "--no-browser",
                    "human-token",
                    "--output",
                ])
                .arg(&output_path)
                .env("NO_PROXY", "127.0.0.1")
                .env("no_proxy", "127.0.0.1")
                .env("HOME", &dir)
                .env("XDG_STATE_HOME", &dir)
                .env("USERPROFILE", &dir)
                .env_remove("REQUEST_METHOD")
                .env_remove("SSL_CERT_FILE")
                .env_remove("SSL_CERT_DIR")
                .stdin(Stdio::null());
            if let Some(path) = &ssl_cert_file {
                command.env("SSL_CERT_FILE", path);
            }
            command.output()
        });
        timeout(Duration::from_secs(30), task)
            .await
            .expect("ck-account timed out")
            .expect("ck-account task did not panic")
            .expect("ck-account runs")
    }
}

#[cfg(feature = "test-seam")]
#[tokio::test]
async fn cli_client_hello_alpn_and_key_exchange_groups_are_unchanged() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
                let groups = hello
                    .client_hello()
                    .named_groups()
                    .expect("named groups")
                    .to_vec();
                let alpn = hello
                    .client_hello()
                    .alpn()
                    .map(|protocols| protocols.map(|p| p.to_vec()).collect::<Vec<_>>())
                    .unwrap_or_default();
                return Ok::<_, Box<dyn std::error::Error>>((groups, alpn));
            }
        }
    }
    .await;
    let _ = child.kill();
    let _ = child.wait_with_output();
    let (groups, alpn) = hello.expect("ClientHello was read");

    // aws-lc-rs's default provider list with HTTP/2 disabled in reqwest.
    assert_eq!(
        groups,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::secp384r1,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
        ]
    );
    assert_eq!(alpn, vec![b"http/1.1".to_vec()]);
}

#[cfg(feature = "test-seam")]
#[tokio::test]
async fn unknown_authority_certificate_is_refused_before_anything_is_sent() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("https://{}", listener.local_addr().unwrap());
    let rx = tls_fixture::spawn_tls_server(listener, None);
    let dir = platform::tempdir();

    let output = tls_fixture::run_human_token(dir.path(), &base_url, None).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("This computer doesn't trust the certificate of 127.0.0.1."),
        "{stderr}"
    );
    assert!(!stderr.contains("connection or request error"), "{stderr}");
    assert!(!dir.path().join("token").exists());

    let observation = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("TLS server observed the connection");
    assert!(!observation.handshake_finished);
    assert_eq!(observation.app_bytes, 0);
    assert!(observation.request_bytes.is_empty());
}

#[cfg(feature = "test-seam")]
#[tokio::test]
async fn certificate_on_the_computer_list_is_accepted_for_an_unknown_issuer() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("https://{}", listener.local_addr().unwrap());
    let rx = tls_fixture::spawn_tls_server(
        listener,
        Some(("403 Forbidden", r#"{"error":"auth_failed"}"#)),
    );
    let dir = platform::tempdir();
    // rustls-native-certs reads SSL_CERT_FILE instead of the OS list, so this
    // simulates an inspecting proxy's authority installed on the computer.
    let ca_pem = dir.path().join("computer-roots.pem");
    std::fs::write(&ca_pem, include_bytes!("fixtures/tls/ca.pem")).unwrap();

    let output = tls_fixture::run_human_token(dir.path(), &base_url, Some(ca_pem)).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("[auth_failed]"), "{stderr}");
    assert!(!stderr.contains("doesn't trust"), "{stderr}");

    let observation = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("TLS server observed the connection");
    assert!(observation.handshake_finished);
    assert!(observation.app_bytes > 0);
    assert!(
        observation
            .request_bytes
            .starts_with(b"POST /v1/login/start "),
        "{:?}",
        String::from_utf8_lossy(&observation.request_bytes)
    );
}

#[cfg(feature = "test-seam")]
#[tokio::test]
async fn non_certificate_connection_failure_keeps_its_message() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("https://{}", listener.local_addr().unwrap());
    let rx = tls_fixture::spawn_drop_server(listener);
    let dir = platform::tempdir();

    let output = tls_fixture::run_human_token(dir.path(), &base_url, None).await;
    rx.recv_timeout(Duration::from_secs(10))
        .expect("server accepted and dropped the connection");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("account-service request failed: connection or request error"),
        "{stderr}"
    );
    assert!(!stderr.contains("doesn't trust"), "{stderr}");
}

#[cfg(feature = "test-seam")]
#[test]
fn requests_go_through_the_proxy_of_the_computer() {
    use std::io::{BufRead, Write};

    // Refuse the connection, and keep the first line of the request.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    let asked = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        std::io::BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        stream
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .unwrap();
        line
    });
    let dir = platform::tempdir();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-account"))
        .args(["--base-url", "https://account.test", "--no-browser"])
        .args(["human-token", "--output"])
        .arg(dir.path().join("token"))
        .env("HOME", dir.path())
        .env("XDG_STATE_HOME", dir.path())
        .env("USERPROFILE", dir.path())
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env("HTTPS_PROXY", proxy)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(
        asked.join().unwrap(),
        "CONNECT account.test:443 HTTP/1.1\r\n"
    );
    assert!(
        stderr.contains("The proxy in this computer's network settings wants a sign-in."),
        "{stderr}"
    );
}
