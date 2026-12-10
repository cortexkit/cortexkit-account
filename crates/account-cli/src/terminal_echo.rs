#[cfg(unix)]
use std::io;

#[cfg(unix)]
pub(crate) struct Guard(libc::c_int, libc::termios);

#[cfg(unix)]
impl Guard {
    pub(crate) fn disable() -> io::Result<Self> {
        Self::disable_fd(libc::STDIN_FILENO)
    }

    fn disable_fd(fd: libc::c_int) -> io::Result<Self> {
        let mut mode = std::mem::MaybeUninit::uninit();
        // tcgetattr initializes mode on success; tcsetattr only reads the initialized copy.
        unsafe {
            if libc::tcgetattr(fd, mode.as_mut_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let original = mode.assume_init();
            let mut hidden = original;
            hidden.c_lflag &= !(libc::ECHO | libc::ECHONL);
            if libc::tcsetattr(fd, libc::TCSANOW, &hidden) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(fd, original))
        }
    }
}

#[cfg(unix)]
impl Drop for Guard {
    fn drop(&mut self) {
        // Restore the original mode even if the bounded read failed.
        unsafe { libc::tcsetattr(self.0, libc::TCSANOW, &self.1) };
    }
}

#[cfg(windows)]
mod windows {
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

    pub(crate) struct Guard(Handle, u32);

    impl Guard {
        pub(crate) fn disable() -> io::Result<Self> {
            // The console API validates the borrowed standard handle; it must not be closed.
            unsafe {
                let handle = GetStdHandle(STD_INPUT_HANDLE);
                let mut mode = 0;
                if GetConsoleMode(handle, &mut mode) == 0
                    || SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(Self(handle, mode))
            }
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe { SetConsoleMode(self.0, self.1) };
        }
    }
}

#[cfg(windows)]
pub(crate) use windows::Guard;

#[cfg(all(test, unix))]
#[test]
fn terminal_echo_is_disabled_only_while_the_secret_is_read() {
    use std::{os::fd::FromRawFd, ptr};

    let (mut master, mut terminal) = (-1, -1);
    // Both descriptors are initialized and owned after a successful openpty.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut terminal,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        },
        0
    );
    let _master = unsafe { std::os::fd::OwnedFd::from_raw_fd(master) };
    let _terminal = unsafe { std::os::fd::OwnedFd::from_raw_fd(terminal) };
    let get_mode = || unsafe {
        let mut mode = std::mem::MaybeUninit::uninit();
        assert_eq!(libc::tcgetattr(terminal, mode.as_mut_ptr()), 0);
        mode.assume_init()
    };
    let mut mode = get_mode();
    mode.c_lflag |= libc::ECHO | libc::ECHONL;
    assert_eq!(
        unsafe { libc::tcsetattr(terminal, libc::TCSANOW, &mode) },
        0
    );
    let original = get_mode().c_lflag;
    let guard = Guard::disable_fd(terminal).unwrap();
    assert_eq!(get_mode().c_lflag & (libc::ECHO | libc::ECHONL), 0);
    drop(guard);
    assert_eq!(get_mode().c_lflag, original);
}
