//! Receives a browser's single-use completion code on numeric IPv4 loopback.
//! Neither request URLs nor headers are logged.
//!
//! For a sign-in the same listener can also serve a one-time address, `/open/<secret>`, that leads
//! to the sign-in page. Other users of this computer can read the arguments of the browser's
//! process. With the real address one of them could sign this computer in to an account of his own.
//! So the browser gets only the one-time address, and the first browser that asks for it is the
//! only one: a second one stops the sign-in.
//!
//! What this can't notice: another user reads the one-time address, asks for it before the
//! owner's browser does and finishes the sign-in, and the owner's browser never asks for it at all
//! or only after the result was accepted. The result is therefore held for [`HOLD_RESULT`], which
//! leaves a slower browser of the owner the time to come second. A browser that never opens the
//! page can still be missed. Then the account that the program shows is the only sign of it.
use crate::machine::{random_secret, raw_secret, ulid, Error};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use reqwest::Url;
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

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
const REFUSED: &str = "Hand-back refused.";
const DONE: &str = "<!doctype html><html><title>CortexKit</title><p>Return to your terminal to check the result.</p></html>";
/// Said to the second browser. The program says the same as `Error::SignInStopped`.
const STOPPED: &str = "<!doctype html><html><title>CortexKit</title><p>Somebody else on this computer opened this sign-in, too, so it was stopped. Nothing was changed. Try again.</p></html>";
const CANCELLED: &str = "<!doctype html><html><title>CortexKit</title><p>Sign-in cancelled. Nothing was removed. Return to your terminal.</p></html>";

/// How long after the one-time address was handed out a result is accepted at the earliest. Until
/// then a browser of the owner that was only slower than somebody else's still stops the sign-in.
const HOLD_RESULT: Duration = Duration::from_secs(10);

pub(crate) fn hold_result() -> Duration {
    // The runs of the whole program in the tests don't wait for this. The tests of the listener
    // move its clock.
    #[cfg(feature = "test-seam")]
    if let Some(ms) = std::env::var("CK_ACCOUNT_TEST_HOLD_RESULT_MS")
        .ok()
        .and_then(|ms| ms.parse().ok())
    {
        return Duration::from_millis(ms);
    }
    HOLD_RESULT
}

/// Proof that this process served its one-time address to exactly one browser, and that the
/// result of the sign-in came after that. Only this module makes one.
#[derive(Debug)]
pub struct OpenedOnce(());

/// The completion code of a sign-in, with the proof if there is one.
type SignInResult = (Zeroizing<String>, Option<OpenedOnce>);

/// The address `/open/<secret>` on this listener, and the sign-in page behind it.
pub(crate) struct OneTimeAddress {
    secret: [u8; 32],
    page: Url,
    /// The cookie that the first browser got. `None` until one asked.
    cookie: Option<[u8; 32]>,
    accept_from: Instant,
}

const OPEN: &str = "/open/";
const COOKIE: &str = "ck_open";

enum Opened {
    /// Not the one-time address, or not its secret.
    No,
    /// The only browser so far. The value is for its cookie.
    Yes(String),
    SecondBrowser,
}

impl OneTimeAddress {
    pub(crate) fn new(page: Url, now: Instant) -> Result<Self, Error> {
        Ok(Self {
            secret: raw_secret(&random_secret())?,
            page,
            cookie: None,
            accept_from: now + hold_result(),
        })
    }

    pub(crate) fn url(&self, port: u16) -> Result<Url, Error> {
        Url::parse(&format!("http://127.0.0.1:{port}{}", self.path())).map_err(|_| Error::Invalid)
    }

    /// Called when the address goes to the browser or to the app.
    pub(crate) fn handed_out(&mut self, now: Instant) {
        self.accept_from = now + hold_result();
    }

    fn path(&self) -> String {
        format!("{OPEN}{}", URL_SAFE_NO_PAD.encode(self.secret))
    }

    fn asks_for_it(&self, target: &str) -> bool {
        target
            .strip_prefix(OPEN)
            .and_then(|secret| raw_secret(secret).ok())
            .is_some_and(|secret| secret.ct_eq(&self.secret).into())
    }

    /// `may_be_first` is false once the result is here: then nobody can be the first any more.
    fn open(&mut self, request: &Request, may_be_first: bool) -> Opened {
        if !self.asks_for_it(&request.target) {
            return Opened::No;
        }
        let Some(cookie) = &self.cookie else {
            if !may_be_first {
                return Opened::No;
            }
            let value = random_secret();
            self.cookie = raw_secret(&value).ok();
            return Opened::Yes(value);
        };
        // Another program at 127.0.0.1 can add cookies of the same name, so each one counts.
        let known = request
            .cookies
            .iter()
            .filter_map(|value| raw_secret(value).ok())
            .fold(subtle::Choice::from(0), |known, value| {
                known | value.ct_eq(cookie)
            });
        if known.into() {
            Opened::Yes(URL_SAFE_NO_PAD.encode(cookie))
        } else {
            Opened::SecondBrowser
        }
    }
}

/// The addresses that the listener sends the browser of a sign-in to.
pub(crate) struct SignInPages {
    pub(crate) address: Option<OneTimeAddress>,
    /// The page of the account service on which the browser ends, after a finished sign-in and
    /// after one that the person ended.
    pub(crate) signed_in: Url,
    pub(crate) stopped: Url,
}

enum HandBackTo {
    Confirmation,
    Removal,
    SignIn(Box<SignInPages>),
}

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

/// What the browser brought so far.
#[derive(Default)]
enum Brought {
    #[default]
    Nothing,
    Result {
        callback: Callback,
        opened: Option<OpenedOnce>,
    },
    SecondBrowser,
}

#[derive(Debug, PartialEq, Eq)]
enum Next {
    GoOn,
    /// The browser has its last page.
    Finished,
}

struct Request {
    target: String,
    /// The values of our cookie.
    cookies: Vec<String>,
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
        match self
            .wait_with(flow, timeout, HandBackTo::Confirmation)
            .await?
        {
            Brought::Result { callback, .. } => callback.code().ok_or(Error::Invalid),
            _ => Err(Error::Timeout),
        }
    }

    pub(crate) async fn wait_removal(
        self,
        flow: &str,
        timeout: Duration,
    ) -> Result<Option<String>, Error> {
        match self.wait_with(flow, timeout, HandBackTo::Removal).await? {
            Brought::Result { callback, .. } => Ok(callback.code()),
            _ => Err(Error::Timeout),
        }
    }

    /// Waits for the result of a sign-in. The proof comes with it if the browser that brought
    /// it could only have the page from the one-time address, and no second browser asked.
    pub(crate) async fn wait_sign_in(
        self,
        flow: &str,
        timeout: Duration,
        pages: SignInPages,
    ) -> Result<SignInResult, Error> {
        signed_in(
            self.wait_with(flow, timeout, HandBackTo::SignIn(Box::new(pages)))
                .await?,
        )
    }

    async fn wait_with(
        self,
        flow: &str,
        timeout: Duration,
        to: HandBackTo,
    ) -> Result<Brought, Error> {
        self.wait_with_accept(flow, timeout, to, Instant::now, TcpListener::accept)
            .await
    }

    async fn wait_with_accept(
        self,
        flow: &str,
        timeout: Duration,
        mut to: HandBackTo,
        now: impl Fn() -> Instant,
        mut accept: impl FnMut(&TcpListener) -> io::Result<(TcpStream, std::net::SocketAddr)>,
    ) -> Result<Brought, Error> {
        ulid(flow)?;
        let timeout = timeout.min(Duration::from_secs(900));
        let deadline = now().checked_add(timeout).ok_or(Error::Timeout)?;
        let mut brought = Brought::Nothing;
        let mut until = deadline;
        let sign_in = matches!(to, HandBackTo::SignIn(_));
        while now() < deadline {
            // A browser that waits in the queue already can be the second one of a sign-in, so
            // the queue is emptied before a sign-in ends.
            let over = now() >= until;
            if over && !sign_in {
                break;
            }
            match accept(&self.listener) {
                Ok((mut stream, peer)) => {
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    let last = if sign_in { deadline } else { until };
                    let budget = last
                        .saturating_duration_since(now())
                        .min(Duration::from_millis(250));
                    let request = read_request(&mut stream, self.port, Instant::now() + budget);
                    let remaining = last.saturating_duration_since(now());
                    if remaining.is_zero() {
                        break;
                    }
                    let had_result = !matches!(brought, Brought::Nothing);
                    let next = self.answer(
                        flow,
                        request,
                        &mut to,
                        &mut brought,
                        |status, extra, body| {
                            stream.set_write_timeout(Some(
                                remaining.min(Duration::from_millis(250)),
                            ))?;
                            respond(&mut stream, status, extra, body)
                        },
                    );
                    if matches!(brought, Brought::SecondBrowser) {
                        break;
                    }
                    let hold = to.accept_from(&brought);
                    if next == Next::Finished {
                        match hold {
                            Some(hold) => until = hold,
                            None => break,
                        }
                    } else if !had_result && !matches!(brought, Brought::Nothing) {
                        let retry = now() + Duration::from_secs(2);
                        until = hold.map_or(retry, |hold| hold.max(retry)).min(deadline);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && over => break,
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
        if matches!(brought, Brought::Nothing) {
            return Err(Error::Timeout);
        }
        Ok(brought)
    }

    /// Answers one request. A browser can reset its own connection even before we set the write
    /// timeout; it can't stop the listener.
    fn answer(
        &self,
        flow: &str,
        request: Result<Request, Error>,
        to: &mut HandBackTo,
        brought: &mut Brought,
        write: impl FnOnce(&str, &str, &str) -> io::Result<()>,
    ) -> Next {
        let accept_decline = !matches!(to, HandBackTo::Confirmation);
        let result = request.as_ref().ok().and_then(|request| {
            parse_callback(
                &request.target,
                self.port,
                flow,
                &self.secret,
                accept_decline,
            )
            .ok()
        });
        if let HandBackTo::SignIn(pages) = to {
            return Self::answer_sign_in(request, result, pages, brought, write);
        }
        if let Brought::Result { callback, .. } = brought {
            match request {
                Ok(request) if request.target == "/machine-enroll/done" => {
                    return if write("200 OK", "", callback.page()).is_ok() {
                        Next::Finished
                    } else {
                        Next::GoOn
                    };
                }
                Err(Error::Timeout | Error::Io(_)) => {
                    // This might be a spare browser connection. Do not let it
                    // take the real redirect's place.
                    let _ = write("200 OK", "", callback.page());
                    return Next::GoOn;
                }
                _ => {}
            }
        } else if let Some(callback) = result {
            *brought = Brought::Result {
                callback,
                opened: None,
            };
            let _ = write("303 See Other", "Location: /machine-enroll/done\r\n", "");
            return Next::GoOn;
        }
        let _ = write("410 Gone", "", REFUSED);
        Next::GoOn
    }

    fn answer_sign_in(
        request: Result<Request, Error>,
        result: Option<Callback>,
        pages: &mut SignInPages,
        brought: &mut Brought,
        write: impl FnOnce(&str, &str, &str) -> io::Result<()>,
    ) -> Next {
        let waits = matches!(brought, Brought::Nothing);
        if let (Ok(request), Some(address)) = (&request, &mut pages.address) {
            match address.open(request, waits) {
                Opened::No => {}
                Opened::Yes(cookie) => {
                    let _ = write(
                        "303 See Other",
                        &format!(
                            "Location: {}\r\nSet-Cookie: {COOKIE}={cookie}; Path={}; HttpOnly; SameSite=Strict\r\n",
                            address.page,
                            address.path(),
                        ),
                        "",
                    );
                    return Next::GoOn;
                }
                Opened::SecondBrowser => {
                    *brought = Brought::SecondBrowser;
                    let _ = write("409 Conflict", "", STOPPED);
                    return Next::Finished;
                }
            }
        }
        // The browser can repeat its last request if it lost the answer, and a connection without
        // a request can be a spare one of the browser. Both get the last page again. The first
        // result counts.
        let gets_last_page =
            result.is_some() || matches!(request, Err(Error::Timeout | Error::Io(_)));
        if let Some(callback) = result.filter(|_| waits) {
            let opened = pages
                .address
                .as_ref()
                .is_some_and(|address| address.cookie.is_some());
            *brought = Brought::Result {
                callback,
                opened: opened.then_some(OpenedOnce(())),
            };
        } else if waits || !gets_last_page {
            let _ = write("410 Gone", "", REFUSED);
            return Next::GoOn;
        }
        let end = match brought {
            Brought::Result {
                callback: Callback::Declined,
                ..
            } => &pages.stopped,
            _ => &pages.signed_in,
        };
        let sent = write("303 See Other", &format!("Location: {end}\r\n"), "").is_ok();
        // After a spare connection, the one with the result still needs its answer.
        if sent && request.is_ok() {
            Next::Finished
        } else {
            Next::GoOn
        }
    }
}

impl HandBackTo {
    /// Until when a finished sign-in still looks for a second browser. A sign-in that nobody
    /// opened through the one-time address has no second one, and one that the person ended is
    /// over at once.
    fn accept_from(&self, brought: &Brought) -> Option<Instant> {
        match (self, brought) {
            (
                Self::SignIn(pages),
                Brought::Result {
                    callback: Callback::Code(_),
                    opened: Some(_),
                },
            ) => pages.address.as_ref().map(|address| address.accept_from),
            _ => None,
        }
    }
}

fn signed_in(brought: Brought) -> Result<SignInResult, Error> {
    match brought {
        Brought::Result {
            callback: Callback::Code(code),
            opened,
        } => Ok((Zeroizing::new(code), opened)),
        Brought::Result {
            callback: Callback::Declined,
            ..
        } => Err(Error::SignInCancelled),
        Brought::SecondBrowser => Err(Error::SignInStopped),
        Brought::Nothing => Err(Error::Timeout),
    }
}

fn read_request(stream: &mut TcpStream, port: u16, deadline: Instant) -> Result<Request, Error> {
    read_request_with(port, deadline, Instant::now, |buf, remaining| {
        stream.set_read_timeout(Some(remaining))?;
        stream.read(buf)
    })
}

// A whole-header budget is not renewed by progress. A peer trickling bytes must
// release the listener for the real browser, and a late final byte cannot win.
fn read_request_with(
    port: u16,
    deadline: Instant,
    mut now: impl FnMut() -> Instant,
    mut read: impl FnMut(&mut [u8], Duration) -> std::io::Result<usize>,
) -> Result<Request, Error> {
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
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k, v.trim()))
        .collect::<Vec<_>>();
    let header = |name: &'static str| {
        headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    };
    let hosts = header("host").collect::<Vec<_>>();
    if hosts != [format!("127.0.0.1:{port}")] {
        return Err(Error::Invalid);
    }
    let cookies = header("cookie")
        .flat_map(|cookies| cookies.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .filter(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value.to_owned())
        .collect();
    Ok(Request {
        target: first[1].to_owned(),
        cookies,
    })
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
    use std::{
        cell::Cell,
        sync::{
            atomic::{AtomicU64, Ordering},
            Arc,
        },
    };

    const FLOW: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const PAGE: &str = "https://account.example/v1/machine/enroll?flow_id=F&open_token=T";
    const SIGNED_IN: &str = "Location: https://account.example/signed-in\r\n";

    fn request(target: &str) -> Result<Request, Error> {
        Ok(Request {
            target: target.into(),
            cookies: vec![],
        })
    }

    /// A sign-in that waits on a clock that only the test moves.
    struct Waiting {
        port: u16,
        secret: String,
        /// `/open/<secret>`
        path: String,
        passed_ms: Arc<AtomicU64>,
        result: tokio::task::JoinHandle<Result<SignInResult, Error>>,
    }

    impl Waiting {
        fn new() -> Self {
            let listener = Loopback::bind().unwrap();
            let (port, secret) = (listener.port, listener.secret.clone());
            let start = Instant::now();
            let passed_ms = Arc::new(AtomicU64::new(0));
            let clock = Arc::clone(&passed_ms);
            let mut address = OneTimeAddress::new(Url::parse(PAGE).unwrap(), start).unwrap();
            address.handed_out(start);
            let url = address.url(port).unwrap();
            assert_eq!(
                url.as_str(),
                format!("http://127.0.0.1:{port}{}", address.path())
            );
            let pages = SignInPages {
                address: Some(address),
                signed_in: Url::parse("https://account.example/signed-in").unwrap(),
                stopped: Url::parse("https://account.example/sign-in-stopped").unwrap(),
            };
            let result = tokio::spawn(async move {
                let brought = listener
                    .wait_with_accept(
                        FLOW,
                        Duration::from_secs(900),
                        HandBackTo::SignIn(Box::new(pages)),
                        move || start + Duration::from_millis(clock.load(Ordering::SeqCst)),
                        TcpListener::accept,
                    )
                    .await?;
                signed_in(brought)
            });
            Self {
                port,
                secret,
                path: url.path().to_owned(),
                passed_ms,
                result,
            }
        }

        fn send(&self, method: &str, target: &str, cookie: &str) -> String {
            let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
            write!(
                stream,
                "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: other=1; {cookie}\r\n\r\n",
                self.port
            )
            .unwrap();
            let mut reply = String::new();
            stream.read_to_string(&mut reply).unwrap();
            reply
        }

        /// The first browser opens the page and gets its cookie.
        fn open(&self) -> String {
            let reply = self.send("GET", &self.path, "");
            assert_leads_to_the_page(&reply);
            let set = reply
                .lines()
                .find_map(|line| line.strip_prefix("Set-Cookie: "))
                .unwrap();
            let (cookie, limits) = set.split_once("; ").unwrap();
            assert_eq!(
                limits,
                format!("Path={}; HttpOnly; SameSite=Strict", self.path)
            );
            let (_, value) = cookie.split_once('=').unwrap();
            assert!(raw_secret(value).is_ok());
            cookie.to_owned()
        }

        fn bring(&self, result: &str) -> String {
            let target = format!(
                "/machine-enroll/complete?flow={FLOW}&secret={}&{result}",
                self.secret
            );
            self.send("GET", &target, "")
        }

        fn pass(&self, time: Duration) {
            let ms = u64::try_from(time.as_millis()).unwrap();
            self.passed_ms.store(ms, Ordering::SeqCst);
        }
    }

    fn assert_leads_to_the_page(reply: &str) {
        assert!(reply.starts_with("HTTP/1.1 303"), "{reply}");
        assert!(reply.contains(&format!("Location: {PAGE}\r\n")), "{reply}");
        assert!(reply.contains("Cache-Control: no-store"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_the_first_browser_uses_up_the_address_and_it_may_ask_again() {
        let waiting = Waiting::new();
        // None of these is a browser that opens the page.
        for (method, target) in [
            ("HEAD", waiting.path.as_str()),
            ("POST", waiting.path.as_str()),
            ("GET", "/favicon.ico"),
            ("GET", "/"),
            ("GET", "/open/"),
            ("GET", &format!("/open/{}", random_secret())),
            ("GET", &format!("{}?again=1", waiting.path)),
        ] {
            let reply = waiting.send(method, target, "");
            assert!(reply.starts_with("HTTP/1.1 410"), "{method}: {reply}");
            assert!(!reply.contains("Set-Cookie") && !reply.contains(PAGE));
        }
        // A connection that the browser opens ahead of its request.
        drop(TcpStream::connect(("127.0.0.1", waiting.port)).unwrap());

        let cookie = waiting.open();
        assert_leads_to_the_page(&waiting.send("GET", &waiting.path, &cookie));
        // Another program on this computer can add a cookie of the same name.
        let two = format!("ck_open={}; {cookie}", random_secret());
        assert_leads_to_the_page(&waiting.send("GET", &waiting.path, &two));
        // After the first browser, too, these stop nothing.
        for method in ["HEAD", "POST"] {
            let reply = waiting.send(method, &waiting.path, "");
            assert!(reply.starts_with("HTTP/1.1 410"), "{method}: {reply}");
        }
        waiting.pass(HOLD_RESULT);
        let code = random_secret();
        assert!(waiting.bring(&format!("code={code}")).contains(SIGNED_IN));
        let (got, opened) = waiting.result.await.unwrap().unwrap();
        assert!(*got == code && opened.is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_second_browser_stops_the_sign_in_before_and_after_its_result() {
        for (cookie, result_first) in [(false, false), (true, false), (false, true)] {
            let waiting = Waiting::new();
            waiting.open();
            if result_first {
                waiting.pass(HOLD_RESULT - Duration::from_millis(1));
                let reply = waiting.bring(&format!("code={}", random_secret()));
                assert!(reply.contains(SIGNED_IN), "{reply}");
            }
            let cookie = if cookie {
                format!("ck_open={}", random_secret())
            } else {
                String::new()
            };
            let page = waiting.send("GET", &waiting.path, &cookie);
            assert!(page.starts_with("HTTP/1.1 409"), "{page}");
            assert!(page.contains(&Error::SignInStopped.to_string()));
            assert!(!page.contains(PAGE) && !page.contains("Set-Cookie"));
            assert!(matches!(
                waiting.result.await.unwrap(),
                Err(Error::SignInStopped)
            ));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_result_is_held_for_ten_seconds_after_the_address_was_handed_out() {
        assert_eq!(HOLD_RESULT, Duration::from_secs(10));
        let waiting = Waiting::new();
        let cookie = waiting.open();
        waiting.pass(HOLD_RESULT - Duration::from_millis(1));
        let result = format!("code={}", random_secret());
        assert!(waiting.bring(&result).contains(SIGNED_IN));
        // The listener still answers: a lost page again, and a reload.
        assert!(waiting.bring(&result).contains(SIGNED_IN));
        assert_leads_to_the_page(&waiting.send("GET", &waiting.path, &cookie));
        // A second result changes nothing.
        waiting.bring(&format!("code={}", random_secret()));
        assert!(!waiting.result.is_finished());
        waiting.pass(HOLD_RESULT);
        let (code, opened) = waiting.result.await.unwrap().unwrap();
        assert!(format!("code={}", *code) == result && opened.is_some());
    }

    /// The time is over while a second browser already waits for its turn.
    #[tokio::test]
    async fn a_second_browser_in_the_queue_stops_a_sign_in_whose_time_is_over() {
        for second_browser in [false, true] {
            let listener = Loopback::bind().unwrap();
            let start = Instant::now();
            let address = OneTimeAddress::new(Url::parse(PAGE).unwrap(), start).unwrap();
            let result = format!(
                "/machine-enroll/complete?flow={FLOW}&secret={}&code={}",
                listener.secret,
                random_secret()
            );
            let mut targets = vec![address.path(), result];
            if second_browser {
                targets.push(address.path());
            }
            let port = listener.port;
            let browsers: Vec<_> = targets
                .iter()
                .map(|target| {
                    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
                    write!(
                        stream,
                        "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                    )
                    .unwrap();
                    stream
                })
                .collect();
            let pages = SignInPages {
                address: Some(address),
                signed_in: Url::parse("https://account.example/signed-in").unwrap(),
                stopped: Url::parse("https://account.example/sign-in-stopped").unwrap(),
            };
            let passed = Cell::new(Duration::ZERO);
            let mut accepted = 0;
            let brought = listener
                .wait_with_accept(
                    FLOW,
                    Duration::from_secs(900),
                    HandBackTo::SignIn(Box::new(pages)),
                    || start + passed.get(),
                    |listener| {
                        let connection = listener.accept()?;
                        accepted += 1;
                        if accepted == 2 {
                            passed.set(HOLD_RESULT);
                        }
                        Ok(connection)
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                matches!(signed_in(brought), Err(Error::SignInStopped)),
                second_browser
            );
            drop(browsers);
        }
    }

    #[test]
    fn nobody_can_be_the_first_browser_once_the_result_is_here() {
        let listener = Loopback::bind().unwrap();
        let address = OneTimeAddress::new(Url::parse(PAGE).unwrap(), Instant::now()).unwrap();
        let path = address.path();
        let mut to = HandBackTo::SignIn(Box::new(SignInPages {
            address: Some(address),
            signed_in: Url::parse("https://account.example/signed-in").unwrap(),
            stopped: Url::parse("https://account.example/sign-in-stopped").unwrap(),
        }));
        let result = format!(
            "/machine-enroll/complete?flow={FLOW}&secret={}&code={}",
            listener.secret,
            random_secret()
        );
        let mut brought = Brought::Nothing;
        // The browser lost this answer, so the listener still waits for it.
        let next = listener.answer(FLOW, request(&result), &mut to, &mut brought, |_, _, _| {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        });
        assert_eq!(next, Next::GoOn);
        listener.answer(
            FLOW,
            request(&path),
            &mut to,
            &mut brought,
            |status, extra, _| {
                assert_eq!((status, extra), ("410 Gone", ""));
                Ok(())
            },
        );
        assert!(matches!(brought, Brought::Result { opened: None, .. }));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_result_without_the_address_has_no_proof_and_is_not_held() {
        let waiting = Waiting::new();
        let reply = waiting.bring(&format!("code={}", random_secret()));
        assert!(reply.contains(SIGNED_IN), "{reply}");
        let (_, opened) = waiting.result.await.unwrap().unwrap();
        assert!(opened.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_end_in_the_browser_is_not_held() {
        let waiting = Waiting::new();
        waiting.open();
        let reply = waiting.bring("error=declined");
        assert!(reply.contains("Location: https://account.example/sign-in-stopped\r\n"));
        assert!(matches!(
            waiting.result.await.unwrap(),
            Err(Error::SignInCancelled)
        ));
    }

    /// The browser can open a second connection that it never uses, or lose the answer. Then the
    /// sign-in still waits for the connection that needs the last page.
    #[test]
    fn a_spare_connection_or_a_lost_answer_does_not_end_a_finished_sign_in() {
        let listener = Loopback::bind().unwrap();
        let mut to = HandBackTo::SignIn(Box::new(SignInPages {
            address: None,
            signed_in: Url::parse("https://account.example/signed-in").unwrap(),
            stopped: Url::parse("https://account.example/sign-in-stopped").unwrap(),
        }));
        let mut brought = Brought::Nothing;
        let result = format!(
            "/machine-enroll/complete?flow={FLOW}&secret={}&code={}",
            listener.secret,
            random_secret()
        );
        for (read, sent, next) in [
            (request(&result), false, Next::GoOn),
            (Err(Error::Timeout), true, Next::GoOn),
            (request(&result), true, Next::Finished),
        ] {
            let got = listener.answer(FLOW, read, &mut to, &mut brought, |status, extra, _| {
                assert_eq!((status, extra), ("303 See Other", SIGNED_IN));
                if sent {
                    Ok(())
                } else {
                    Err(io::Error::from(io::ErrorKind::BrokenPipe))
                }
            });
            assert_eq!(got, next);
        }
    }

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
                    HandBackTo::Confirmation,
                    Instant::now,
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
        let mut brought = Brought::Nothing;
        let mut to = HandBackTo::Confirmation;
        let reset = Err(io::Error::from(io::ErrorKind::ConnectionReset).into());
        assert!(
            listener.answer(flow, reset, &mut to, &mut brought, |_, _, _| {
                // On macOS, setting the write timeout of a reset socket can fail with EINVAL.
                Err(io::Error::from(io::ErrorKind::InvalidInput))
            }) == Next::GoOn
        );
        assert!(matches!(brought, Brought::Nothing));

        let code = random_secret();
        let callback = format!(
            "/machine-enroll/complete?flow={flow}&secret={}&code={code}",
            listener.secret,
        );
        let next = listener.answer(
            flow,
            request(&callback),
            &mut to,
            &mut brought,
            |status, extra, _| {
                assert_eq!(status, "303 See Other");
                assert_eq!(extra, "Location: /machine-enroll/done\r\n");
                Ok(())
            },
        );
        assert_eq!(next, Next::GoOn);
        assert!(matches!(
            brought,
            Brought::Result { callback: Callback::Code(got), opened: None } if got == code
        ));
    }

    #[test]
    fn a_slow_or_lost_final_page_points_to_the_terminal_but_a_refusal_stays_refused() {
        let listener = Loopback::bind().unwrap();
        let flow = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let mut to = HandBackTo::Confirmation;
        let mut brought = Brought::Result {
            callback: Callback::Code(random_secret()),
            opened: None,
        };
        for refused in [request("/not-done"), Err(Error::Invalid)] {
            assert!(
                listener.answer(flow, refused, &mut to, &mut brought, |status, _, body| {
                    assert_eq!(status, "410 Gone");
                    assert_eq!(body, "Hand-back refused.");
                    Ok(())
                }) == Next::GoOn
            );
        }
        for (read, finished) in [
            (request("/machine-enroll/done"), Next::Finished),
            (Err(Error::Timeout), Next::GoOn),
            (
                Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
                Next::GoOn,
            ),
        ] {
            assert_eq!(
                listener.answer(flow, read, &mut to, &mut brought, |status, _, body| {
                    assert_eq!(status, "200 OK");
                    assert!(body.contains("Return to your terminal to check the result."));
                    Ok(())
                }),
                finished,
            );
        }
        assert!(matches!(brought, Brought::Result { .. }));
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
        let slow = read_request_with(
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
        let queued = read_request_with(
            1234,
            ceremony_deadline,
            || now.get(),
            |buf, _| {
                buf[..request.len()].copy_from_slice(request.as_bytes());
                Ok(request.len())
            },
        )
        .unwrap();
        assert_eq!(callback(&queued.target, 1234, flow, &secret).unwrap(), code);
        let late = read_request_with(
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
            read_request_with(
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
