//! `libpam.so.0`, reimplemented as a thin client of the oxipam daemon.
//!
//! This is the one crate in the project that contains `unsafe`: it is the
//! C ABI. The rules it follows:
//!
//! - every exported function checks its pointers before use, and catches
//!   panics so none crosses into C;
//! - the handle is a `Box<Handle>`; what C sees is its address;
//! - strings handed to the application (`pam_get_item`, `pam_getenv`,
//!   `pam_strerror`) point into storage the handle owns and that does not
//!   move until the value changes;
//! - no decision about authentication is made here. The shim forwards,
//!   answers conversation requests and applies process effects.

pub mod api;
pub mod effects;
pub mod private;
pub mod ffi;
pub mod handle;
pub mod host;
pub mod modapi;
pub mod modpriv;
pub mod sandbox;

use std::ffi::CString;

/// Log through syslog, as libpam does (`LOG_AUTHPRIV`).
pub(crate) fn log_at(prio: libc::c_int, msg: &str) {
    // syslog(3) drops one newline at the end of a message; modules do
    // write them ("...crypto backend.\n").
    let msg = msg.strip_suffix('\n').unwrap_or(msg);
    let clean: String = msg.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if let Ok(c) = CString::new(clean) {
        // SAFETY: both format and argument are valid NUL-terminated strings.
        unsafe { libc::syslog(libc::LOG_AUTHPRIV | prio, c"%s".as_ptr(), c.as_ptr()) };
    }
}

/// A line Linux-PAM's libpam writes too, in the same words: its prefix is
/// plain "PAM".
pub(crate) fn log_pam(msg: &str) {
    log_at(libc::LOG_ERR, &format!("PAM {msg}"));
}

/// A line of this library's own (the daemon cannot be reached, ...).
pub(crate) fn log_err(msg: &str) {
    log_at(libc::LOG_ERR, &format!("PAM (oxipam) {msg}"));
}

/// Run `f`; if it panics, return `on_panic` instead of unwinding into C.
pub(crate) fn guard<T>(on_panic: T, f: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(_) => {
            log_err("internal error (panic caught at the C boundary)");
            on_panic
        }
    }
}
