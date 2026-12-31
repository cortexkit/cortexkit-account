//! What ends a run from outside: a signal, or the program that started it and went away.

use std::{io::Read, time::Duration};

use crate::terminal_echo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Ctrl-C.
    Interrupted,
    /// SIGTERM.
    Terminated,
    /// Nobody reads the lines any more.
    OutputClosed,
    /// The other program closed the pipe that it had given this one as input. Windows has no
    /// SIGTERM, so an app ends the run with this.
    InputClosed,
}

const LOOK_AGAIN: Duration = Duration::from_millis(250);

pub struct Ending {
    interrupts: Option<Interrupts>,
    #[cfg(unix)]
    terminations: Option<tokio::signal::unix::Signal>,
    input_closed: tokio::sync::watch::Receiver<bool>,
}

#[cfg(unix)]
type Interrupts = tokio::signal::unix::Signal;
#[cfg(windows)]
type Interrupts = tokio::signal::windows::CtrlC;

impl Ending {
    /// From now on the signals don't end this program by themselves.
    pub fn watch() -> Self {
        let (send, input_closed) = tokio::sync::watch::channel(false);
        if input_is_a_pipe() {
            std::thread::spawn(move || {
                let mut input = std::io::stdin().lock();
                let mut ignored = [0; 256];
                loop {
                    match input.read(&mut ignored) {
                        Ok(1..) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                        _ => break,
                    }
                }
                let _ = send.send(true);
            });
        }
        Self {
            interrupts: terminal_echo::interrupts().ok(),
            #[cfg(unix)]
            terminations: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .ok(),
            input_closed,
        }
    }

    pub async fn wait(&mut self) -> End {
        let interrupted = async {
            match &mut self.interrupts {
                Some(signal) => signal.recv().await,
                None => std::future::pending().await,
            }
        };
        #[cfg(unix)]
        let terminated = async {
            match &mut self.terminations {
                Some(signal) => signal.recv().await,
                None => std::future::pending().await,
            }
        };
        #[cfg(windows)]
        let terminated = std::future::pending::<Option<()>>();
        let input_closed = async {
            // Without a pipe the sender is gone from the start, and that says nothing.
            if self.input_closed.wait_for(|closed| *closed).await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        let output_closed = async {
            while !output_is_closed() {
                tokio::time::sleep(LOOK_AGAIN).await;
            }
        };
        tokio::select! {
            _ = interrupted => End::Interrupted,
            _ = terminated => End::Terminated,
            () = input_closed => End::InputClosed,
            () = output_closed => End::OutputClosed,
        }
    }
}

impl End {
    /// Ends this program the way its parent expects after such an end.
    pub fn exit(self) -> ! {
        match self {
            Self::Interrupted => terminal_echo::end_by_interrupt(),
            #[cfg(unix)]
            Self::Terminated => {
                // SAFETY: with the default action back in place, the signal ends this process.
                unsafe {
                    libc::signal(libc::SIGTERM, libc::SIG_DFL);
                    libc::raise(libc::SIGTERM);
                }
                std::process::exit(143);
            }
            #[cfg(windows)]
            Self::Terminated => std::process::exit(1),
            Self::OutputClosed => std::process::exit(1),
            Self::InputClosed => std::process::exit(0),
        }
    }
}

/// Whether a program holds the other end of the input. A terminal, a file or a null device can end
/// without meaning anything by it.
#[cfg(unix)]
fn input_is_a_pipe() -> bool {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat fills `stat` if it succeeds, and only then it is read.
    unsafe {
        libc::fstat(libc::STDIN_FILENO, stat.as_mut_ptr()) == 0
            && matches!(
                stat.assume_init().st_mode & libc::S_IFMT,
                libc::S_IFIFO | libc::S_IFSOCK
            )
    }
}

#[cfg(windows)]
fn input_is_a_pipe() -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
    // SAFETY: the standard handle is only borrowed, and the call checks it.
    unsafe { GetFileType(std::io::stdin().as_raw_handle() as _) == FILE_TYPE_PIPE }
}

#[cfg(unix)]
fn output_is_closed() -> bool {
    let mut stdout = libc::pollfd {
        fd: libc::STDOUT_FILENO,
        // macOS tells of the closed end only if something is asked for.
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: there is exactly one descriptor to look at, and no time to wait.
    unsafe {
        libc::poll(&mut stdout, 1, 0) > 0 && stdout.revents & (libc::POLLERR | libc::POLLHUP) != 0
    }
}

/// Windows says it only when the next line is written, which then ends the run as well.
#[cfg(windows)]
fn output_is_closed() -> bool {
    false
}
