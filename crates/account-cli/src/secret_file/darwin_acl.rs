//! Darwin ACLs can grant mutation rights even when the POSIX mode denies them.

use std::{ffi::c_void, io, os::fd::RawFd, ptr};

const EXTENDED: i32 = 0x100;
const ALLOW: u32 = 1;
const FIRST_ENTRY: i32 = 0;
const NEXT_ENTRY: i32 = -1;
// Write data/add file, delete, append/add subdirectory, delete child,
// write attributes/extended attributes/security, and change owner.
const MUTATION: u64 =
    (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 8) | (1 << 10) | (1 << 12) | (1 << 13);

// These descriptor-based APIs are declared in Darwin's <sys/acl.h>, not libc.
extern "C" {
    fn acl_init(count: i32) -> *mut c_void;
    fn acl_set_fd(fd: RawFd, acl: *mut c_void) -> i32;
    fn acl_get_fd_np(fd: RawFd, kind: i32) -> *mut c_void;
    fn acl_get_entry(acl: *mut c_void, id: i32, entry: *mut *mut c_void) -> i32;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut u32) -> i32;
    fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> i32;
    fn acl_free(acl: *mut c_void) -> i32;
}

struct Acl(*mut c_void);

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: this is a non-null allocation from acl_init or acl_get_fd_np.
        unsafe { acl_free(self.0) };
    }
}

pub(super) fn clear_inherited(fd: RawFd) -> io::Result<()> {
    // SAFETY: acl_init(0) requests an empty ACL; the caller holds fd open.
    let acl = unsafe { acl_init(0) };
    if acl.is_null() {
        return Err(io::Error::last_os_error());
    }
    let acl = Acl(acl);
    // SAFETY: the ACL and fd remain valid throughout the call.
    if unsafe { acl_set_fd(fd, acl.0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn allows_mutation(fd: RawFd) -> io::Result<bool> {
    any_entry(fd, |tag, mask| tag == ALLOW && mask & MUTATION != 0)
}

#[cfg(test)]
pub(super) fn has_entries(fd: RawFd) -> io::Result<bool> {
    any_entry(fd, |_, _| true)
}

fn any_entry(fd: RawFd, matches: impl Fn(u32, u64) -> bool) -> io::Result<bool> {
    // SAFETY: the caller holds the open descriptor throughout the check.
    let acl = unsafe { acl_get_fd_np(fd, EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTSUP) => Ok(false),
            _ => Err(error),
        };
    }
    let acl = Acl(acl);
    let mut id = FIRST_ENTRY;
    loop {
        let mut entry = ptr::null_mut();
        // SAFETY: the ACL remains allocated, and each out-parameter is writable.
        if unsafe { acl_get_entry(acl.0, id, &mut entry) } != 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(libc::EINVAL) {
                Ok(false) // End of the ACL.
            } else {
                Err(error)
            };
        }
        let mut tag = 0;
        let mut mask = 0;
        // SAFETY: entry was returned by acl_get_entry and is owned by acl.
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0
            || unsafe { acl_get_permset_mask_np(entry, &mut mask) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if matches(tag, mask) {
            return Ok(true);
        }
        id = NEXT_ENTRY;
    }
}
