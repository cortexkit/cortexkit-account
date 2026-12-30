//! Receives a browser's single-use completion code on numeric IPv4 loopback.
//! Neither request URLs nor headers are logged.
use crate::machine::{random_secret, raw_secret, ulid, Error};
use reqwest::Url;
use std::{
    io::{self, Read, Write},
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
const DONE: &str = "<!doctype html><html><title>CortexKit</title><p>Return to your terminal to check the result.</p></html>";
const CANCELLED: &str = "<!doctype html><html><title>CortexKit</title><p>Sign-in cancelled. Nothing was removed. Return to your terminal.</p></html>";

enum Callback {
    Code(String),
    Declined,
}

impl Callback {
    fn code(self) -> Option<String> {
        match self {
            Self::Code(code) => Some(code),
            Self::Declined => None,
        }
    }

    fn page(&self) -> &'static str {
        match self {
            Self::Code(_) => DONE,
            Self::Declined => CANCELLED,
        }
    }
}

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
        self.wait_with(flow, timeout, false)
            .await?
            .code()
            .ok_or(Error::Invalid)
    }

    pub(crate) async fn wait_removal(
        self,
        flow: &str,
        timeout: Duration,
    ) -> Result<Option<String>, Error> {
        Ok(self.wait_with(flow, timeout, true).await?.code())
    }

    async fn wait_with(
        self,
        flow: &str,
        timeout: Duration,
        accept_decline: bool,
    ) -> Result<Callback, Error> {
        self.wait_with_accept(flow, timeout, accept_decline, TcpListener::accept)
            .await
    }

    async fn wait_with_accept(
        self,
        flow: &str,
        timeout: Duration,
        accept_decline: bool,
        mut accept: impl FnMut(&TcpListener) -> io::Result<(TcpStream, std::net::SocketAddr)>,
    ) -> Result<Callback, Error> {
        ulid(flow)?;
        let timeout = timeout.min(Duration::from_secs(900));
        let deadline = Instant::now().checked_add(timeout).ok_or(Error::Timeout)?;
        let mut completion: Option<Callback> = None;
        let mut clean_deadline = deadline;
        while Instant::now() < clean_deadline {
            match accept(&self.listener) {
                Ok((mut stream, peer)) => {
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    let header_deadline =
                        (Instant::now() + Duration::from_millis(250)).min(clean_deadline);
                    let target = read_target(&mut stream, self.port, header_deadline);
                    let remaining = clean_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let had_handback = completion.is_some();
                    if self.answer(
                        flow,
                        target,
                        &mut completion,
                        accept_decline,
                        |status, extra, body| {
                            stream.set_write_timeout(Some(
                                remaining.min(Duration::from_millis(250)),
                            ))?;
                            respond(&mut stream, status, extra, body)
                        },
                    ) {
                        break;
                    }
                    if !had_handback && completion.is_some() {
                        clean_deadline = (Instant::now() + Duration::from_secs(2)).min(deadline);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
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

    /// Returns true once the final page has been sent. A browser can reset its own
    /// connection even before we set the write timeout; it can't stop the listener.
    fn answer(
        &self,
        flow: &str,
        target: Result<String, Error>,
        completion: &mut Option<Callback>,
        accept_decline: bool,
        write: impl FnOnce(&str, &str, &str) -> io::Result<()>,
    ) -> bool {
        if let Some(result) = completion {
            match target {
                Ok(target) if target == "/machine-enroll/done" => {
                    return write("200 OK", "", result.page()).is_ok();
                }
                Err(Error::Timeout | Error::Io(_)) => {
                    // This might be a spare browser connection. Do not let it
                    // take the real redirect's place.
                    let _ = write("200 OK", "", result.page());
                    return false;
                }
                _ => {}
            }
        } else if let Ok(target) = target {
            if let Ok(result) =
                parse_callback(&target, self.port, flow, &self.secret, accept_decline)
            {
                *completion = Some(result);
                let _ = write("303 See Other", "Location: /machine-enroll/done\r\n", "");
                return false;
            }
        }
        let _ = write("410 Gone", "", "Hand-back refused.");
        false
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
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        if bytes.len() + n > 8192 {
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
    parse_callback(target, port, flow, secret, false)?
        .code()
        .ok_or(Error::Invalid)
}

fn parse_callback(
    target: &str,
    port: u16,
    flow: &str,
    secret: &str,
    accept_decline: bool,
) -> Result<Callback, Error> {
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
    // Exactly three pairs plus the two required bindings leave room for only
    // one code or decline, never both or any duplicate.
    if let Ok(code) = field("code") {
        raw_secret(code)?;
        Ok(Callback::Code(code.to_owned()))
    } else if accept_decline && field("error")? == "declined" {
        Ok(Callback::Declined)
    } else {
        Err(Error::Invalid)
    }
}

fn respond(stream: &mut TcpStream, status: &str, extra: &str, body: &str) -> io::Result<()> {
    write!(stream, "HTTP/1.1 {status}\r\n{HEADERS}{extra}Content-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[tokio::test]
    async fn transient_accept_errors_do_not_end_the_handoff() {
        for kind in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
        ] {
            let listener = Loopback::bind().unwrap();
            let mut attempts = 0;
            let result = listener
                .wait_with_accept(
                    "01ARZ3NDEKTSV4RRFFQ69G5FAV",
                    Duration::from_secs(1),
                    false,
                    |_| {
                        attempts += 1;
                        Err(io::Error::from(if attempts == 1 {
                            kind
                        } else {
                            io::ErrorKind::PermissionDenied
                        }))
                    },
                )
                .await;
            assert_eq!(attempts, 2, "{kind:?} stopped the listener");
            assert!(
                matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied)
            );
        }
    }

    #[test]
    fn a_browser_socket_reset_does_not_end_the_handoff() {
        let listener = Loopback::bind().unwrap();
        let flow = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let mut completion = None;
        let reset = Err(io::Error::from(io::ErrorKind::ConnectionReset).into());
        assert!(
            !listener.answer(flow, reset, &mut completion, false, |_, _, _| {
                // On macOS, setting the write timeout of a reset socket can fail with EINVAL.
                Err(io::Error::from(io::ErrorKind::InvalidInput))
            })
        );
        assert!(completion.is_none());

        let code = random_secret();
        let callback = format!(
            "/machine-enroll/complete?flow={flow}&secret={}&code={code}",
            listener.secret,
        );
        assert!(!listener.answer(
            flow,
            Ok(callback),
            &mut completion,
            false,
            |status, extra, _| {
                assert_eq!(status, "303 See Other");
                assert_eq!(extra, "Location: /machine-enroll/done\r\n");
                Ok(())
            }
        ));
        assert!(completion.and_then(Callback::code).as_ref() == Some(&code));
    }

    #[test]
    fn a_slow_or_lost_final_page_points_to_the_terminal_but_a_refusal_stays_refused() {
        let listener = Loopback::bind().unwrap();
        let flow = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let mut completion = Some(Callback::Code(random_secret()));
        for refused in [Ok("/not-done".to_owned()), Err(Error::Invalid)] {
            assert!(
                !listener.answer(flow, refused, &mut completion, false, |status, _, body| {
                    assert_eq!(status, "410 Gone");
                    assert_eq!(body, "Hand-back refused.");
                    Ok(())
                })
            );
        }
        for (read, finished) in [
            (Ok("/machine-enroll/done".to_owned()), true),
            (Err(Error::Timeout), false),
            (
                Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                false,
            ),
        ] {
            assert_eq!(
                listener.answer(flow, read, &mut completion, false, |status, _, body| {
                    assert_eq!(status, "200 OK");
                    assert!(body.contains("Return to your terminal to check the result."));
                    Ok(())
                }),
                finished,
            );
        }
        assert!(completion.is_some());
    }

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
