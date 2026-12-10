//! Receives a browser's single-use completion code on numeric IPv4 loopback.
//! Neither request URLs nor headers are logged.
use crate::machine::{random_secret, raw_secret, ulid, Error};
use reqwest::Url;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

pub struct Loopback {
    listener: TcpListener,
    // Fields drop in declaration order. The test's weak probe expires only
    // after `listener` closes, even if another listener reuses its old port.
    #[cfg(feature = "test-seam")]
    released: std::sync::Arc<()>,
    pub secret: String,
    pub port: u16,
}

const HEADERS: &str = "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\nX-Frame-Options: DENY\r\n";
const DONE: &str = "<!doctype html><html><title>CortexKit</title><p>Hand-back received. Return to your terminal.</p></html>";

impl Loopback {
    pub fn bind() -> Result<Self, Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        if port < 1024 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            listener,
            #[cfg(feature = "test-seam")]
            released: std::sync::Arc::new(()),
            secret: random_secret(),
            port,
        })
    }

    #[cfg(feature = "test-seam")]
    pub fn owner_release_probe(&self) -> std::sync::Weak<()> {
        std::sync::Arc::downgrade(&self.released)
    }

    pub async fn wait(self, flow: &str, timeout: Duration) -> Result<String, Error> {
        ulid(flow)?;
        let timeout = timeout.min(Duration::from_secs(900));
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Timeout)?;
        let mut completion = None;
        let mut clean_deadline = deadline;
        while Instant::now() < clean_deadline {
            match self.listener.accept() {
                Ok((mut stream, peer)) => {
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    stream.set_nonblocking(false)?;
                    let header_deadline =
                        (Instant::now() + Duration::from_millis(250)).min(clean_deadline);
                    let target = read_target(&mut stream, self.port, header_deadline);
                    let remaining = clean_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    stream.set_write_timeout(Some(remaining.min(Duration::from_millis(250))))?;
                    if let Ok(target) = target {
                        if completion.is_some() && target == "/machine-enroll/done" {
                            respond(&mut stream, "200 OK", "", DONE);
                            break;
                        }
                        if completion.is_none() {
                            if let Ok(code) = callback(&target, self.port, flow, &self.secret) {
                                completion = Some(code);
                                respond(
                                    &mut stream,
                                    "303 See Other",
                                    "Location: /machine-enroll/done\r\n",
                                    "",
                                );
                                clean_deadline =
                                    (Instant::now() + Duration::from_secs(2)).min(deadline);
                                continue;
                            }
                        }
                    }
                    respond(&mut stream, "410 Gone", "", "Hand-back refused.");
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(e) => return Err(e.into()),
            }
        }
        // No script is served. A browser may retain the original URL in global history:
        // the completion code is single-use and consumed by the CLI within seconds, and
        // the handoff secret is per-flow, so the retained values confer no lasting access.
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // A concurrent process spawn can briefly inherit the socket before exec
            // closes CLOEXEC descriptors. Shut down the socket, not just this handle,
            // so an inherited descriptor cannot keep accepting connections.
            unsafe {
                libc::shutdown(self.listener.as_raw_fd(), libc::SHUT_RDWR);
            }
        }
        completion.ok_or(Error::Timeout)
    }
}

fn read_target(stream: &mut TcpStream, port: u16, deadline: Instant) -> Result<String, Error> {
    read_target_with(port, deadline, Instant::now, |buf, remaining| {
        stream.set_read_timeout(Some(remaining))?;
        stream.read(buf)
    })
}

// A whole-header budget is not renewed by progress. A peer trickling bytes must
// release the listener for the real browser, and a late final byte cannot win.
fn read_target_with(
    port: u16,
    deadline: Instant,
    mut now: impl FnMut() -> Instant,
    mut read: impl FnMut(&mut [u8], Duration) -> std::io::Result<usize>,
) -> Result<String, Error> {
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    while !bytes.windows(4).any(|b| b == b"\r\n\r\n") {
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return Err(Error::Timeout);
        }
        let n = read(&mut buf, remaining)?;
        if now() >= deadline {
            return Err(Error::Timeout);
        }
        if n == 0 || bytes.len() + n > 8192 {
            return Err(Error::Invalid);
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::Invalid)?;
    let mut lines = text.split("\r\n");
    let first = lines
        .next()
        .ok_or(Error::Invalid)?
        .split(' ')
        .collect::<Vec<_>>();
    if first.len() != 3 || first[0] != "GET" || first[2] != "HTTP/1.1" {
        return Err(Error::Invalid);
    }
    let hosts = lines
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim())
        .collect::<Vec<_>>();
    if hosts != [format!("127.0.0.1:{port}")] {
        return Err(Error::Invalid);
    }
    Ok(first[1].to_owned())
}

pub fn callback(target: &str, port: u16, flow: &str, secret: &str) -> Result<String, Error> {
    if !target.starts_with("/machine-enroll/complete?") || target.contains('#') {
        return Err(Error::Invalid);
    }
    let url =
        Url::parse(&format!("http://127.0.0.1:{port}{target}")).map_err(|_| Error::Invalid)?;
    let pairs = url.query_pairs().collect::<Vec<_>>();
    if pairs.len() != 3 {
        return Err(Error::Invalid);
    }
    let field = |name: &str| -> Result<&str, Error> {
        pairs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, value)| value.as_ref())
            .ok_or(Error::Invalid)
    };
    let got_flow = field("flow")?;
    let got_secret = raw_secret(field("secret")?)?;
    let expected = raw_secret(secret)?;
    // Compare fixed-size values with subtle, never a data-dependent string equality.
    let flow_bytes: [u8; 26] = got_flow.as_bytes().try_into().map_err(|_| Error::Invalid)?;
    let expected_flow: [u8; 26] = flow.as_bytes().try_into().map_err(|_| Error::Invalid)?;
    let matches = flow_bytes.ct_eq(&expected_flow) & got_secret.ct_eq(&expected);
    if !bool::from(matches) {
        return Err(Error::Invalid);
    }
    let code = field("code")?;
    raw_secret(code)?;
    Ok(code.to_owned())
}

fn respond(stream: &mut TcpStream, status: &str, extra: &str, body: &str) {
    let _ = write!(stream, "HTTP/1.1 {status}\r\n{HEADERS}{extra}Content-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn slow_headers_release_the_queue_and_late_callbacks_are_refused() {
        let start = Instant::now();
        let now = Cell::new(start);
        let flow = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let secret = random_secret();
        let code = random_secret();
        let target = format!("/machine-enroll/complete?flow={flow}&secret={secret}&code={code}");
        let request = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:1234\r\n\r\n");
        let ceremony_deadline = start + Duration::from_secs(1);
        let header_deadline = start + Duration::from_millis(250);
        let slow = read_target_with(
            1234,
            header_deadline,
            || now.get(),
            |buf, budget| {
                now.set(now.get() + Duration::from_millis(100).min(budget));
                buf[0] = b'G';
                Ok(1)
            },
        );
        assert!(matches!(slow, Err(Error::Timeout)));
        assert_eq!(now.get(), header_deadline);
        // The next queued request has the original ceremony budget, not a new one.
        let queued = read_target_with(
            1234,
            ceremony_deadline,
            || now.get(),
            |buf, _| {
                buf[..request.len()].copy_from_slice(request.as_bytes());
                Ok(request.len())
            },
        )
        .unwrap();
        assert_eq!(callback(&queued, 1234, flow, &secret).unwrap(), code);
        let late = read_target_with(
            1234,
            ceremony_deadline,
            || now.get(),
            |buf, _| {
                now.set(ceremony_deadline);
                buf[..request.len()].copy_from_slice(request.as_bytes());
                Ok(request.len())
            },
        );
        assert!(matches!(late, Err(Error::Timeout)));
        let mut read_after_expiry = false;
        assert!(matches!(
            read_target_with(
                1234,
                ceremony_deadline,
                || now.get(),
                |_, _| {
                    read_after_expiry = true;
                    Ok(0)
                }
            ),
            Err(Error::Timeout)
        ));
        assert!(!read_after_expiry);
    }
}
