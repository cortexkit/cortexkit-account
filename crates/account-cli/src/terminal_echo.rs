//! Hides what a person types at a prompt for a code. The terminal keeps its mode after this
//! program ends, so its echo has to come back whichever way the prompt ends.

use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

#[cfg(unix)]
type Mode = (libc::c_int, libc::termios);
/// The console handle, as a number because a raw pointer can't be shared, and its mode.
#[cfg(windows)]
type Mode = (usize, u32);

/// The terminal's own mode while a prompt hides its input.
static HIDDEN: Mutex<Option<Mode>> = Mutex::new(None);
static FOREGROUND_OWNS_INTERRUPT: AtomicBool = AtomicBool::new(false);

/// A foreground question handles Ctrl-C itself so that it can withdraw the staged join.
pub(crate) struct ForegroundInterrupt {
    received: bool,
}

impl ForegroundInterrupt {
    pub(crate) fn take_over() -> Self {
        FOREGROUND_OWNS_INTERRUPT.store(true, Ordering::SeqCst);
        // Tokio's signal handler persists after the foreground listener is dropped.
        // Keep the normal Ctrl-C behavior for the rest of the login, even without a pasted code.
        restore_on_interrupt();
        Self { received: false }
    }

    pub(crate) fn received(&mut self) {
        self.received = true;
    }
}

impl Drop for ForegroundInterrupt {
    fn drop(&mut self) {
        // After Ctrl-C, the normal handler may still see that same signal. Don't let it end
        // the command before the foreground question's refusal finishes withdrawing the join.
        if !self.received {
            FOREGROUND_OWNS_INTERRUPT.store(false, Ordering::SeqCst);
        }
    }
}

pub(crate) struct Guard;

impl Guard {
    pub(crate) fn disable() -> io::Result<Self> {
        restore_on_interrupt();
        #[cfg(unix)]
        let terminal = libc::STDIN_FILENO;
        #[cfg(windows)]
        let terminal = windows::input();
        Self::hide(terminal)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        restore();
    }
}

fn restore() {
    let mut hidden = HIDDEN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(mode) = hidden.take() {
        set_mode(&mode);
    }
}

#[cfg(unix)]
impl Guard {
    fn hide(terminal: libc::c_int) -> io::Result<Self> {
        let mut mode = std::mem::MaybeUninit::uninit();
        // tcgetattr initializes mode on success; tcsetattr only reads the initialized copy.
        unsafe {
            if libc::tcgetattr(terminal, mode.as_mut_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let original = mode.assume_init();
            let mut hidden = original;
            hidden.c_lflag &= !(libc::ECHO | libc::ECHONL);
            // Saved first, so that an interrupt right after the change can undo it.
            *HIDDEN
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((terminal, original));
            let guard = Self;
            if libc::tcsetattr(terminal, libc::TCSANOW, &hidden) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(guard)
        }
    }
}

#[cfg(unix)]
fn set_mode((terminal, mode): &Mode) {
    unsafe { libc::tcsetattr(*terminal, libc::TCSANOW, mode) };
}

/// Ctrl-C ends a program without running its destructors. Once a prompt listens for the signal,
/// a task restores the echo if needed and ends the program the way the signal normally would.
fn restore_on_interrupt() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // Without a handler the prompt still works, so a failure isn't worth ending it.
        let Ok(mut interrupts) = interrupts() else {
            return;
        };
        tokio::spawn(async move {
            while interrupts.recv().await.is_some() {
                if !FOREGROUND_OWNS_INTERRUPT.load(Ordering::SeqCst) {
                    restore();
                    println!();
                    end_by_interrupt();
                }
            }
        });
    });
}

#[cfg(unix)]
pub(crate) fn interrupts() -> io::Result<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
}

#[cfg(windows)]
pub(crate) fn interrupts() -> io::Result<tokio::signal::windows::CtrlC> {
    tokio::signal::windows::ctrl_c()
}

#[cfg(unix)]
pub(crate) fn was_interrupted(status: std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt;
    status.signal() == Some(libc::SIGINT)
}

#[cfg(windows)]
const CONTROL_C_EXIT: i32 = 0xC000_013A_u32 as i32;

#[cfg(windows)]
pub(crate) fn was_interrupted(status: std::process::ExitStatus) -> bool {
    status.code() == Some(CONTROL_C_EXIT)
}

#[cfg(unix)]
pub(crate) fn end_by_interrupt() -> ! {
    // With the default action back in place, the signal ends this process, and its parent
    // sees that it was interrupted.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::raise(libc::SIGINT);
    }
    std::process::exit(130);
}

#[cfg(windows)]
pub(crate) fn end_by_interrupt() -> ! {
    // STATUS_CONTROL_C_EXIT, with which Windows itself ends an interrupted program.
    std::process::exit(CONTROL_C_EXIT);
}

#[cfg(windows)]
mod windows {
    use super::{Guard, HIDDEN};
    use std::{ffi::c_void, io};

    type Handle = *mut c_void;
    const STD_INPUT_HANDLE: u32 = (-10_i32) as u32;
    const ENABLE_ECHO_INPUT: u32 = 4;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(kind: u32) -> Handle;
        fn GetConsoleMode(handle: Handle, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: Handle, mode: u32) -> i32;
    }

    /// The borrowed standard handle, which must not be closed.
    pub(super) fn input() -> usize {
        unsafe { GetStdHandle(STD_INPUT_HANDLE) as usize }
    }

    impl Guard {
        pub(super) fn hide(console: usize) -> io::Result<Self> {
            let handle = console as Handle;
            let mut mode = 0;
            // The console API validates the handle.
            unsafe {
                if GetConsoleMode(handle, &mut mode) == 0 {
                    return Err(io::Error::last_os_error());
                }
                // Saved first, so that an interrupt right after the change can undo it.
                *HIDDEN
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((console, mode));
                let guard = Self;
                if SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(guard)
            }
        }
    }

    pub(super) fn set_mode((console, mode): &(usize, u32)) {
        unsafe { SetConsoleMode(*console as Handle, *mode) };
    }
}

#[cfg(windows)]
use windows::set_mode;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        io::Read,
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::process::ExitStatusExt,
        },
        process::{Command, Stdio},
    };

    const PROMPT: &str = "Hidden prompt: ";

    /// A terminal with its echo on: the side of the person, and the side of the program.
    fn terminal() -> (OwnedFd, OwnedFd) {
        let (mut master, mut terminal) = (-1, -1);
        // Both descriptors are initialized and owned after a successful openpty.
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut terminal,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(opened, 0);
        let sides = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(terminal)) };
        let mut mode = mode(&sides.1);
        mode.c_lflag |= libc::ECHO | libc::ECHONL;
        set_mode(&(sides.1.as_raw_fd(), mode));
        sides
    }

    fn mode(terminal: &OwnedFd) -> libc::termios {
        let mut mode = std::mem::MaybeUninit::uninit();
        unsafe {
            assert_eq!(libc::tcgetattr(terminal.as_raw_fd(), mode.as_mut_ptr()), 0);
            mode.assume_init()
        }
    }

    #[test]
    fn terminal_echo_is_disabled_only_while_the_secret_is_read() {
        let (_master, terminal) = terminal();
        let original = mode(&terminal).c_lflag;
        let guard = Guard::hide(terminal.as_raw_fd()).unwrap();
        assert_eq!(mode(&terminal).c_lflag & (libc::ECHO | libc::ECHONL), 0);
        drop(guard);
        assert_eq!(mode(&terminal).c_lflag, original);
    }

    #[test]
    fn an_interrupt_at_a_hidden_prompt_gives_the_echo_back() {
        let (_master, terminal) = terminal();
        let original = mode(&terminal).c_lflag;
        let mut prompting = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "terminal_echo::tests::hidden_prompt_subprocess",
                "--nocapture",
            ])
            .stdin(terminal.try_clone().unwrap())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = prompting.stdout.take().unwrap();
        let mut shown = Vec::new();
        while !shown.ends_with(PROMPT.as_bytes()) {
            let mut byte = [0];
            output.read_exact(&mut byte).expect("the prompt appears");
            shown.push(byte[0]);
        }
        assert_eq!(mode(&terminal).c_lflag & (libc::ECHO | libc::ECHONL), 0);
        unsafe { libc::kill(prompting.id() as libc::pid_t, libc::SIGINT) };
        let status = prompting.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGINT), "{status:?}");
        assert_eq!(mode(&terminal).c_lflag, original);
    }

    /// Started by the test above, with a terminal as its stdin.
    #[test]
    #[ignore]
    fn hidden_prompt_subprocess() {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async { crate::flow::prompt_secret(PROMPT).map(drop) })
            .unwrap();
    }
}
