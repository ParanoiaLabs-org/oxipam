//! `pam_modutil_drop_priv`, `pam_modutil_regain_priv` and
//! `pam_modutil_sanitize_helper_fds`: ports of Linux-PAM's
//! `pam_modutil_priv.c` and `pam_modutil_sanitize.c`.
//!
//! Modules call these around file access as the user and before running a
//! helper program. They act on the process they run in, which for a hosted
//! module is the module host.

use crate::guard;
use crate::handle::Handle;
use libc::{c_int, gid_t, uid_t};
use std::ptr;

/// `struct pam_modutil_privs` from `<security/pam_modutil.h>`.
#[repr(C)]
pub struct Privs {
    pub grplist: *mut gid_t,
    pub number_of_groups: c_int,
    pub allocated: c_int,
    pub old_gid: gid_t,
    pub old_uid: uid_t,
    pub is_dropped: c_int,
}

const _: () = assert!(std::mem::size_of::<Privs>() == 32);

const PRIV_MAGIC: c_int = 0x1004_000a;
const PRIV_MAGIC_DONOTHING: c_int = 0xdead_000au32 as c_int;

fn log(pamh: *mut Handle, prio: c_int, what: &str) {
    let err = std::io::Error::last_os_error();
    if let Ok(c) = std::ffi::CString::new(format!("{what}: {err}")) {
        // SAFETY: `pamh` is the caller's handle or NULL; a valid C string.
        unsafe { crate::modapi::oxipam_syslog_str(pamh, prio, c.as_ptr()) };
    }
}

fn change_uid(uid: uid_t, save: Option<&mut uid_t>) -> bool {
    // SAFETY: setfsuid has no memory-safety preconditions.
    let tmp = unsafe { libc::setfsuid(uid) } as uid_t;
    if let Some(s) = save {
        *s = tmp;
    }
    // SAFETY: as above. The second call reports the value now in effect.
    unsafe { libc::setfsuid(uid) as uid_t == uid }
}

fn change_gid(gid: gid_t, save: Option<&mut gid_t>) -> bool {
    // SAFETY: setfsgid has no memory-safety preconditions.
    let tmp = unsafe { libc::setfsgid(gid) } as gid_t;
    if let Some(s) = save {
        *s = tmp;
    }
    // SAFETY: as above.
    unsafe { libc::setfsgid(gid) as gid_t == gid }
}

fn cleanup(p: &mut Privs) -> c_int {
    if p.allocated != 0 {
        p.allocated = 0;
        // SAFETY: `allocated` is set only when grplist came from calloc below.
        unsafe { libc::free(p.grplist.cast()) };
    }
    p.grplist = ptr::null_mut();
    p.number_of_groups = 0;
    -1
}

/// Switch file-system identity and groups to those of `pw`.
///
/// # Safety
/// `p` must point to a `struct pam_modutil_privs` initialised with
/// `PAM_MODUTIL_DEF_PRIVS`; `pw` to a valid `struct passwd`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_drop_priv(pamh: *mut Handle, p: *mut Privs, pw: *const libc::passwd) -> c_int {
    guard(-1, || {
        if p.is_null() || pw.is_null() {
            return -1;
        }
        // SAFETY: checked non-NULL; valid by contract.
        let (p, pw) = unsafe { (&mut *p, &*pw) };
        if p.is_dropped != 0 {
            log(pamh, libc::LOG_CRIT, "pam_modutil_drop_priv: called with dropped privileges");
            return -1;
        }
        // Not root: nothing we can do. Switching to root: nothing to do.
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 || pw.pw_uid == 0 {
            p.is_dropped = PRIV_MAGIC_DONOTHING;
            return 0;
        }
        if p.grplist.is_null() || p.number_of_groups <= 0 {
            log(pamh, libc::LOG_CRIT, "pam_modutil_drop_priv: called without room for supplementary groups");
            return -1;
        }
        // SAFETY: a zero-size query.
        let res = unsafe { libc::getgroups(0, ptr::null_mut()) };
        if res < 0 {
            log(pamh, libc::LOG_ERR, "pam_modutil_drop_priv: getgroups failed");
            return -1;
        }
        p.allocated = 0;
        if res > p.number_of_groups {
            // SAFETY: calloc of `res` gid_t.
            p.grplist = unsafe { libc::calloc(res as usize, std::mem::size_of::<gid_t>()) }.cast();
            if p.grplist.is_null() {
                log(pamh, libc::LOG_CRIT, "out of memory");
                return cleanup(p);
            }
            p.allocated = 1;
            p.number_of_groups = res;
        }
        // SAFETY: grplist has room for number_of_groups entries.
        let res = unsafe { libc::getgroups(p.number_of_groups, p.grplist) };
        if res < 0 {
            log(pamh, libc::LOG_ERR, "pam_modutil_drop_priv: getgroups failed");
            return cleanup(p);
        }
        p.number_of_groups = res;

        // Leave the credentials consistent: undo what succeeded if a later
        // step fails. Supplementary groups are best effort.
        // SAFETY: pw_name is a C string in a valid passwd.
        if unsafe { libc::initgroups(pw.pw_name, pw.pw_gid) } != 0 {
            log(pamh, libc::LOG_WARNING, "pam_modutil_drop_priv: initgroups failed");
            // SAFETY: an empty list.
            if unsafe { libc::setgroups(0, ptr::null()) } != 0 {
                log(pamh, libc::LOG_ERR, "pam_modutil_drop_priv: setgroups failed");
                return cleanup(p);
            }
        }
        if !change_gid(pw.pw_gid, Some(&mut p.old_gid)) {
            log(pamh, libc::LOG_ERR, "pam_modutil_drop_priv: change_gid failed");
            // SAFETY: the list saved above.
            unsafe { libc::setgroups(p.number_of_groups as usize, p.grplist) };
            return cleanup(p);
        }
        if !change_uid(pw.pw_uid, Some(&mut p.old_uid)) {
            log(pamh, libc::LOG_ERR, "pam_modutil_drop_priv: change_uid failed");
            change_gid(p.old_gid, None);
            // SAFETY: the list saved above.
            unsafe { libc::setgroups(p.number_of_groups as usize, p.grplist) };
            return cleanup(p);
        }
        p.is_dropped = PRIV_MAGIC;
        0
    })
}

/// Undo `pam_modutil_drop_priv`.
///
/// # Safety
/// `p` must be the structure a successful `pam_modutil_drop_priv` filled.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_regain_priv(pamh: *mut Handle, p: *mut Privs) -> c_int {
    guard(-1, || {
        if p.is_null() {
            return -1;
        }
        // SAFETY: checked non-NULL; valid by contract.
        let p = unsafe { &mut *p };
        match p.is_dropped {
            PRIV_MAGIC_DONOTHING => {
                p.is_dropped = 0;
                return 0;
            }
            PRIV_MAGIC => {}
            _ => {
                log(pamh, libc::LOG_CRIT, "pam_modutil_regain_priv: called with invalid state");
                return -1;
            }
        }
        if !change_uid(p.old_uid, None) {
            log(pamh, libc::LOG_ERR, "pam_modutil_regain_priv: change_uid failed");
            return cleanup(p);
        }
        if !change_gid(p.old_gid, None) {
            log(pamh, libc::LOG_ERR, "pam_modutil_regain_priv: change_gid failed");
            return cleanup(p);
        }
        // SAFETY: the list saved by drop_priv.
        if unsafe { libc::setgroups(p.number_of_groups as usize, p.grplist) } != 0 {
            log(pamh, libc::LOG_ERR, "pam_modutil_regain_priv: setgroups failed");
            return cleanup(p);
        }
        p.is_dropped = 0;
        cleanup(p);
        0
    })
}

const IGNORE_FD: c_int = 0;
const PIPE_FD: c_int = 1;
const NULL_FD: c_int = 2;

fn redirect_in_pipe(pamh: *mut Handle, fd: c_int, name: &str) -> c_int {
    let mut pair = [0 as c_int; 2];
    // SAFETY: `pair` has room for two descriptors.
    if unsafe { libc::pipe(pair.as_mut_ptr()) } < 0 {
        log(pamh, libc::LOG_ERR, "Could not create pipe");
        return -1;
    }
    // SAFETY: descriptors we just created.
    unsafe { libc::close(pair[1]) };
    if pair[0] == fd {
        return fd;
    }
    let mut out = fd;
    // SAFETY: plain descriptor duplication.
    if unsafe { libc::dup2(pair[0], fd) } != fd {
        log(pamh, libc::LOG_ERR, &format!("dup2 of {name} failed"));
        out = -1;
    }
    // SAFETY: our descriptor.
    unsafe { libc::close(pair[0]) };
    out
}

fn redirect_out_null(pamh: *mut Handle, fd: c_int, name: &str) -> c_int {
    // SAFETY: a valid path.
    let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY) };
    if null < 0 {
        log(pamh, libc::LOG_ERR, "open of /dev/null failed");
        return -1;
    }
    if null == fd {
        return fd;
    }
    let mut out = fd;
    // SAFETY: plain descriptor duplication.
    if unsafe { libc::dup2(null, fd) } != fd {
        log(pamh, libc::LOG_ERR, &format!("dup2 of {name} failed"));
        out = -1;
    }
    // SAFETY: our descriptor.
    unsafe { libc::close(null) };
    out
}

fn redirect_out(pamh: *mut Handle, mode: c_int, fd: c_int, name: &str) -> c_int {
    match mode {
        PIPE_FD if redirect_in_pipe(pamh, fd, name) < 0 => -1,
        NULL_FD if redirect_out_null(pamh, fd, name) < 0 => -1,
        _ => fd,
    }
}

fn close_fds() {
    // SAFETY: closes descriptors above stderr in this process only
    // (CLOSE_RANGE_UNSHARE), which is the point of this function.
    if unsafe { libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_UNSHARE as c_int) } == 0 {
        return;
    }
    let mut rlim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `rlim` is a valid out pointer.
    let ok = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0;
    let top: c_int = if !ok || rlim.rlim_max > 65535 {
        65535
    } else if rlim.rlim_max < 20 {
        20
    } else {
        rlim.rlim_max as c_int - 1
    };
    for fd in (3..=top).rev() {
        // SAFETY: closing a descriptor number is always memory safe.
        unsafe { libc::close(fd) };
    }
}

/// Redirect the standard descriptors and close all others, for a child
/// that is about to exec a helper.
///
/// # Safety
/// Meant for a freshly forked child: it closes every other descriptor of
/// the process.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_sanitize_helper_fds(
    pamh: *mut Handle,
    stdin_mode: c_int,
    stdout_mode: c_int,
    stderr_mode: c_int,
) -> c_int {
    guard(-1, || {
        if stdin_mode != IGNORE_FD && redirect_in_pipe(pamh, 0, "stdin") < 0 {
            return -1;
        }
        if redirect_out(pamh, stdout_mode, 1, "stdout") < 0 {
            return -1;
        }
        if stderr_mode != IGNORE_FD && stdout_mode == stderr_mode {
            // SAFETY: plain descriptor duplication.
            if unsafe { libc::dup2(1, 2) } != 2 {
                log(pamh, libc::LOG_ERR, "dup2 of stderr failed");
                return -1;
            }
        } else if redirect_out(pamh, stderr_mode, 2, "stderr") < 0 {
            return -1;
        }
        close_fds();
        0
    })
}
