use std::{
    io::Read,
    net::TcpListener,
    sync::Arc,
    time::{Duration, Instant},
};

use cortexkit_account_cli::client::{AccountClient, ClientError};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig, ServerConnection,
};

// One test in this binary so proxy environment variables can be cleared for the
// whole process without racing another test's reqwest client construction.
#[tokio::test]
async fn transport_error_class_is_kept_for_an_untrusted_certificate() {
    for key in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        std::env::remove_var(key);
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("https://{}", listener.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut accepted = None;
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    accepted = Some(stream);
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        let Some(mut stream) = accepted else {
            let _ = tx.send(0usize);
            return;
        };
        stream
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let certs = vec![
            CertificateDer::from(include_bytes!("fixtures/tls/leaf.der").to_vec()),
            CertificateDer::from(include_bytes!("fixtures/tls/ca.der").to_vec()),
        ];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("fixtures/tls/server-key-pkcs8.der").to_vec(),
        ));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let mut conn = ServerConnection::new(Arc::new(config)).unwrap();
        let mut app_bytes = 0usize;
        while Instant::now() < deadline {
            while conn.wants_write() {
                if conn.write_tls(&mut stream).is_err() {
                    break;
                }
            }
            let mut buf = [0u8; 1024];
            while let Ok(n) = conn.reader().read(&mut buf) {
                if n == 0 {
                    break;
                }
                app_bytes += n;
            }
            match conn.read_tls(&mut stream) {
                Ok(0) => break,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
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
        let _ = tx.send(app_bytes);
    });

    let client = AccountClient::new(&base_url).unwrap();
    let error = match client
        .public_raw(
            reqwest::Method::POST,
            "/v1/login/start",
            Some(&serde_json::json!({"method": "github"})),
        )
        .await
    {
        Ok(_) => panic!("unknown authority certificate must be refused"),
        Err(error) => error,
    };

    assert!(
        matches!(&error, ClientError::Transport(inner) if !inner.is_timeout()),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "This computer doesn't trust the certificate of 127.0.0.1."
    );
    let ClientError::Transport(inner) = &error else {
        unreachable!()
    };
    assert_eq!(
        inner.url().map(|url| url.path()),
        Some("/"),
        "an error keeps the server's name, not the path"
    );
    let app_bytes = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("server thread reported received bytes");
    assert_eq!(app_bytes, 0);
}
