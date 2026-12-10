use reqwest::Url;

#[cfg(target_os = "macos")]
pub(crate) fn open(url: &Url) -> bool {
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
pub(crate) fn open(url: &Url) -> bool {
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
pub(crate) fn open(url: &Url) -> bool {
    use std::process::Stdio;

    // Linux desktops do not share a native browser API. The system opener takes the
    // URL in argv; users who cannot expose it there can choose manual opening instead.
    linux_browser_command(|path| std::path::Path::new(path).is_file()).is_some_and(|mut command| {
        command
            .arg(url.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    })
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
