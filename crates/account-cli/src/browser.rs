//! Opens a page in the person's browser. macOS and Windows say at once whether that
//! worked. A Linux opener is a program of its own, and with some desktops it runs as long
//! as the browser that it starts, so nothing may wait for its end.

use reqwest::Url;
use std::future::Future;
#[cfg(any(target_os = "linux", all(test, unix)))]
use std::time::Duration;

/// How long a failure of the opener is still looked for.
#[cfg(any(target_os = "linux", all(test, unix)))]
const START_LIMIT: Duration = Duration::from_secs(1);

/// A page that is being opened.
pub(crate) struct Opening(State);

enum State {
    Settled(bool),
    /// The opener runs, and says here whether it worked when it ends.
    #[cfg(any(target_os = "linux", all(test, unix)))]
    Starting(std::sync::mpsc::Receiver<bool>),
}

impl Opening {
    pub(crate) fn settled(opened: bool) -> Self {
        Self(State::Settled(opened))
    }

    /// Whether the page was opened, for a caller with nothing to do meanwhile. An opener
    /// that is still running when the limit is over counts as one that worked.
    pub(crate) fn opened(self) -> bool {
        match self.0 {
            State::Settled(opened) => opened,
            #[cfg(any(target_os = "linux", all(test, unix)))]
            State::Starting(ended) => ended.recv_timeout(START_LIMIT).unwrap_or(true),
        }
    }

    async fn opened_meanwhile(self) -> bool {
        match self.0 {
            State::Settled(opened) => opened,
            #[cfg(any(target_os = "linux", all(test, unix)))]
            State::Starting(ended) => {
                let deadline = tokio::time::Instant::now() + START_LIMIT;
                while tokio::time::Instant::now() < deadline {
                    if let Ok(opened) = ended.try_recv() {
                        return opened;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                true
            }
        }
    }

    /// Does `work` while the page opens, and shows the link if that fails.
    pub(crate) async fn during<T>(
        self,
        show_link: impl FnOnce(),
        work: impl Future<Output = T>,
    ) -> T {
        let watch = async {
            if !self.opened_meanwhile().await {
                show_link();
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            // A failure that is known already is shown before the work starts.
            biased;
            () = watch => unreachable!("the watch never ends"),
            result = work => result,
        }
    }
}

/// Starts an opener and leaves it running, also after this program ends. A thread waits for
/// it, so that it doesn't stay behind as a zombie.
#[cfg(any(target_os = "linux", all(test, unix)))]
pub(crate) fn start(mut opener: std::process::Command, url: &Url) -> Opening {
    use std::{os::unix::process::CommandExt, process::Stdio};

    // In a group of its own, Ctrl-C in this terminal doesn't end the browser too.
    let started = opener
        .arg(url.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn();
    let Ok(mut opener) = started else {
        return Opening::settled(false);
    };
    let (ended, starting) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let opened = opener.wait().is_ok_and(|status| status.success());
        let _ = ended.send(opened);
    });
    Opening(State::Starting(starting))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn open(url: &Url) -> Opening {
    Opening::settled(open_now(url))
}

#[cfg(target_os = "macos")]
fn open_now(url: &Url) -> bool {
    use std::{ffi::c_void, ptr};

    type CfUrl = *const c_void;
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFURLCreateWithBytes(
            allocator: *const c_void,
            bytes: *const u8,
            length: isize,
            encoding: u32,
            base_url: CfUrl,
        ) -> CfUrl;
        fn CFRelease(value: *const c_void);
    }
    #[link(name = "CoreServices", kind = "framework")]
    extern "C" {
        fn LSOpenCFURLRef(url: CfUrl, launched_url: *mut CfUrl) -> i32;
    }

    const UTF8: u32 = 0x0800_0100;
    let bytes = url.as_str().as_bytes();
    let Ok(len) = isize::try_from(bytes.len()) else {
        return false;
    };
    // LaunchServices hands the URL to the default browser without an opener's argv.
    // CoreFoundation copies the bytes and returns an owned reference on success.
    unsafe {
        let url = CFURLCreateWithBytes(ptr::null(), bytes.as_ptr(), len, UTF8, ptr::null());
        if url.is_null() {
            return false;
        }
        let status = LSOpenCFURLRef(url, ptr::null_mut());
        CFRelease(url);
        status == 0
    }
}

#[cfg(windows)]
fn open_now(url: &Url) -> bool {
    use std::{ffi::c_void, ptr};

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            window: *mut c_void,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> *mut c_void;
    }

    let url = url.as_str().encode_utf16().chain([0]).collect::<Vec<_>>();
    // ShellExecute avoids a CLI opener process. The registered browser handler may still
    // receive the URL on its own command line. The buffer is NUL-terminated and lives
    // through the synchronous call.
    unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            ptr::null(),
            url.as_ptr(),
            ptr::null(),
            ptr::null(),
            1,
        ) as isize
            > 32
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn open(url: &Url) -> Opening {
    // Linux desktops do not share a native browser API. The system opener takes the
    // URL in argv; users who cannot expose it there can choose manual opening instead.
    linux_browser_command(|path| std::path::Path::new(path).is_file())
        .map_or_else(|| Opening::settled(false), |opener| start(opener, url))
}

#[cfg(target_os = "linux")]
fn linux_browser_command(mut is_file: impl FnMut(&str) -> bool) -> Option<std::process::Command> {
    ["/usr/bin/xdg-open", "/bin/xdg-open"]
        .into_iter()
        .find(|path| is_file(path))
        .map(std::process::Command::new)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn browser_searches_only_fixed_linux_system_paths() {
    assert_eq!(
        linux_browser_command(|_| true).unwrap().get_program(),
        "/usr/bin/xdg-open"
    );
    assert_eq!(
        linux_browser_command(|path| path.starts_with("/bin/"))
            .unwrap()
            .get_program(),
        "/bin/xdg-open"
    );
    assert!(linux_browser_command(|_| false).is_none());
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::machine_listener::Loopback;
    use std::{
        cell::Cell,
        io::{Read, Write},
        net::TcpStream,
        path::Path,
        process::Command,
    };

    fn opener(script: &str, folder: &Path) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]).current_dir(folder);
        command
    }

    fn page() -> Url {
        Url::parse("https://account.cortexkit.io/v1/machine/enroll").unwrap()
    }

    fn get(port: u16, target: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            stream,
            "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        reply
    }

    fn eventually(what: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..1000 {
            if done() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("{what}");
    }

    #[tokio::test]
    async fn the_redirect_is_served_while_the_opener_still_runs() {
        let folder = crate::test_support::private_tempdir();
        let path = folder.path().to_owned();
        // Ends when the test allows it. Its own limit keeps a caller that waits for it from
        // hanging the test, and leaves a mark.
        let script = "echo $$ > pid.new; mv pid.new started; n=0; \
             while [ ! -e release ]; do n=$((n+1)); \
             if [ $n -gt 200 ]; then : > gave-up; exit 1; fi; sleep 0.05; done; : > ended";
        let listener = Loopback::bind().unwrap();
        let (port, secret) = (listener.port, listener.secret.clone());
        let flow = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let code = crate::machine::random_secret();
        let target = format!("/machine-enroll/complete?flow={flow}&secret={secret}&code={code}");
        let started = path.join("started");
        let browser = std::thread::spawn(move || {
            eventually("the opener never started", || started.exists());
            assert!(get(port, &target).starts_with("HTTP/1.1 303"));
            get(port, "/machine-enroll/done")
        });
        let link_shown = Cell::new(false);
        let received = start(opener(script, &path), &page())
            .during(
                || link_shown.set(true),
                listener.wait(flow, Duration::from_secs(30)),
            )
            .await;
        assert_eq!(received.unwrap(), code);
        assert!(browser
            .join()
            .unwrap()
            .contains("Return to your terminal to check the result."));
        assert!(!path.join("gave-up").exists() && !path.join("ended").exists());
        assert!(!link_shown.get());

        // The opener goes on by itself, and is gone after its end.
        let pid = std::fs::read_to_string(path.join("started")).unwrap();
        let pid = pid.trim().parse::<libc::pid_t>().unwrap();
        // Signal 0 only asks whether the process exists; a zombie still does.
        let exists = || unsafe { libc::kill(pid, 0) } == 0;
        assert!(exists());
        std::fs::write(path.join("release"), "").unwrap();
        eventually("the opener is a zombie", || !exists());
        assert!(path.join("ended").exists());
    }

    #[tokio::test]
    async fn an_opener_that_fails_shows_the_link_while_the_work_goes_on() {
        let folder = crate::test_support::private_tempdir();
        let missing = Command::new(folder.path().join("missing"));
        for opener in [opener("exit 3", folder.path()), missing] {
            let shown = Cell::new(false);
            start(opener, &page())
                .during(|| shown.set(true), async {
                    while !shown.get() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await;
        }
    }

    #[test]
    fn a_caller_without_other_work_learns_whether_the_page_opened() {
        let folder = crate::test_support::private_tempdir();
        let opened = |script: &str| start(opener(script, folder.path()), &page()).opened();
        // `$0` is the first argument after the script, the address of the page.
        assert!(opened(
            "[ \"$0\" = https://account.cortexkit.io/v1/machine/enroll ]"
        ));
        assert!(!opened("exit 3"));
        assert!(!start(Command::new(folder.path().join("missing")), &page()).opened());
    }
}
