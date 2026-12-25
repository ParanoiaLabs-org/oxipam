//! The module-side interface (`pam_modules.h`, `pam_ext.h`,
//! `pam_modutil.h`) as seen from an *application's* handle.
//!
//! These symbols must exist because modules and a few applications link
//! against them. On a handle that belongs to an application, functions that
//! Linux-PAM reserves for modules answer the way Linux-PAM does when an
//! application calls them (`PAM_SYSTEM_ERR`). The conversation and lookup
//! helpers work normally.

use std::os::unix::ffi::OsStrExt;
use crate::api::handle;
use crate::ffi::CleanupFn;
use crate::guard;
use crate::handle::{AppConv, Handle};
use libc::{c_char, c_int, c_void, gid_t, uid_t};
use oxipam_proto::consts::*;
use oxipam_proto::wire::ConvMsg;
use oxipam_proto::PamCode;
use std::ffi::{CStr, CString};
use std::ptr;

const SUCCESS: c_int = PamCode::Success as c_int;
const SYSTEM_ERR: c_int = PamCode::SystemErr as c_int;
const ABORT: c_int = PamCode::Abort as c_int;

/// `pam_set_data`: attach data to the transaction. Module-only: on an
/// application's handle it fails like Linux-PAM's does.
///
/// # Safety
/// `pamh` must be a live handle; `name` a C string; `cleanup`, if given,
/// must accept the data pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_set_data(
    pamh: *mut Handle,
    name: *const c_char,
    data: *mut c_void,
    cleanup: Option<CleanupFn>,
) -> c_int {
    guard(ABORT, || {
        let previous = {
            // SAFETY: per the function contract; the borrow ends before any
            // callback runs.
            let Some(h) = (unsafe { handle(pamh) }) else { return SYSTEM_ERR };
            let Some(host) = h.host.as_mut() else { return SYSTEM_ERR };
            if name.is_null() {
                return SYSTEM_ERR;
            }
            // SAFETY: checked non-NULL; a C string by contract.
            let name = unsafe { CStr::from_ptr(name) };
            match host.data.iter_mut().find(|e| e.name.as_c_str() == name) {
                Some(e) => {
                    let old = (e.data, e.cleanup);
                    e.data = data;
                    e.cleanup = cleanup;
                    Some(old)
                }
                None => {
                    host.data.insert(0, crate::host::DataEntry { name: name.to_owned(), data, cleanup });
                    None
                }
            }
        };
        if let Some((old_data, Some(f))) = previous {
            // SAFETY: the callback registered with the old data, called as
            // documented for a replacement.
            unsafe { f(pamh, old_data, PAM_DATA_REPLACE as c_int | SUCCESS) };
        }
        SUCCESS
    })
}

/// `pam_get_data`: module-only.
///
/// # Safety
/// `pamh` must be a live handle; `name` a C string; `data` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_get_data(pamh: *const Handle, name: *const c_char, data: *mut *const c_void) -> c_int {
    guard(ABORT, || {
        // SAFETY: per the function contract. The handle is not mutated.
        let Some(h) = (unsafe { handle(pamh.cast_mut()) }) else { return SYSTEM_ERR };
        let Some(host) = h.host.as_ref() else { return SYSTEM_ERR };
        if name.is_null() || data.is_null() {
            return SYSTEM_ERR;
        }
        // SAFETY: checked non-NULL; a C string by contract.
        let name = unsafe { CStr::from_ptr(name) };
        match host.data.iter().find(|e| e.name.as_c_str() == name) {
            Some(e) => {
                // SAFETY: checked non-NULL.
                unsafe { *data = e.data };
                SUCCESS
            }
            None => PamCode::NoModuleData.as_i32(),
        }
    })
}

fn one_message(h: &mut Handle, style: u32, text: &[u8]) -> Result<Option<oxipam_proto::Secret>, c_int> {
    let mut conv = AppConv(h.conv);
    let mut replies = conv.run(&[ConvMsg { style, text: text.to_vec() }])?;
    Ok(replies.pop().flatten())
}

/// `pam_get_user`: the user name, asking through the conversation if unset.
///
/// # Safety
/// `pamh` must be a live handle; `user` writable; `prompt` a string or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_get_user(pamh: *mut Handle, user: *mut *const c_char, prompt: *const c_char) -> c_int {
    guard(ABORT, || {
        // SAFETY: per the function contract.
        let Some(h) = (unsafe { handle(pamh) }) else { return SYSTEM_ERR };
        if user.is_null() {
            return SYSTEM_ERR;
        }
        // SAFETY: checked non-NULL.
        unsafe { *user = ptr::null() };
        if h.items.user.is_none() {
            if h.fail_user != 0 {
                return h.fail_user;
            }
            let text: Vec<u8> = if !prompt.is_null() {
                // SAFETY: non-NULL prompt is a C string.
                unsafe { CStr::from_ptr(prompt) }.to_bytes().to_vec()
            } else if let Some(p) = &h.items.user_prompt {
                p.as_bytes().to_vec()
            } else {
                b"login:".to_vec()
            };
            match one_message(h, PAM_PROMPT_ECHO_ON, &text) {
                Ok(Some(name)) => h.items.user = Some(CString::new(name.expose()).unwrap_or_default()),
                Ok(None) => {
                    h.fail_user = PamCode::ConvErr.as_i32();
                    return h.fail_user;
                }
                Err(code) => {
                    let code = match PamCode::from_i32(code) {
                        Some(PamCode::BufErr | PamCode::ConvAgain | PamCode::ConvErr) => code,
                        _ => PamCode::ConvErr.as_i32(),
                    };
                    if code != PamCode::ConvAgain.as_i32() {
                        h.fail_user = code;
                    }
                    return code;
                }
            }
        }
        // SAFETY: checked non-NULL.
        unsafe { *user = h.items.user.as_ref().map_or(ptr::null(), |c| c.as_ptr()) };
        SUCCESS
    })
}

/// Body of `pam_prompt`/`pam_vprompt` after formatting (see `variadic.c`).
///
/// # Safety
/// `pamh` must be a live handle; `response` NULL or writable; `msg` a string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxipam_prompt_str(
    pamh: *mut Handle,
    style: c_int,
    response: *mut *mut c_char,
    msg: *const c_char,
) -> c_int {
    guard(ABORT, || {
        // SAFETY: per the function contract.
        let Some(h) = (unsafe { handle(pamh) }) else { return SYSTEM_ERR };
        if msg.is_null() {
            return SYSTEM_ERR;
        }
        if h.conv.conv.is_none() {
            pam_log(Some(h), libc::LOG_ERR, "no conversation function");
            return SYSTEM_ERR;
        }
        // SAFETY: checked non-NULL; a C string by contract.
        let text = unsafe { CStr::from_ptr(msg) }.to_bytes();
        match one_message(h, style as u32, text) {
            Ok(reply) => {
                if !response.is_null() {
                    let out = match reply {
                        // SAFETY: strndup copies len bytes and adds a NUL.
                        Some(s) => unsafe { libc::strndup(s.expose().as_ptr().cast(), s.len()) },
                        None => ptr::null_mut(),
                    };
                    // SAFETY: checked non-NULL.
                    unsafe { *response = out };
                }
                SUCCESS
            }
            Err(code) => {
                pam_log(Some(h), libc::LOG_ERR, "conversation failed");
                code
            }
        }
    })
}

/// Body of `pam_syslog`/`pam_vsyslog` after formatting.
///
/// # Safety
/// `pamh` NULL or a live handle; `msg` a string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxipam_syslog_str(pamh: *const Handle, priority: c_int, msg: *const c_char) {
    guard((), || {
        if msg.is_null() {
            return;
        }
        // SAFETY: checked non-NULL; a C string by contract.
        let text = unsafe { CStr::from_ptr(msg) }.to_string_lossy();
        // SAFETY: per the function contract.
        let h = unsafe { handle(pamh.cast_mut()) };
        pam_log(h, priority, &text);
    })
}

/// `pam_syslog` for a handle: through the daemon when a module is running
/// in the helper (the line belongs to the application, which the daemon
/// can reach), else straight to the system log with libpam's prefix.
pub(crate) fn pam_log(h: Option<&mut Handle>, priority: c_int, text: &str) {
    let service = h.as_ref().and_then(|h| h.items.service.as_ref().map(|s| s.to_string_lossy().into_owned()));
    if let Some(host) = h.and_then(|h| h.host.as_mut()) {
        host.log(priority, service.as_deref().unwrap_or(""), text);
        return;
    }
    crate::log_at(priority & 0x7, &format!("PAM {text}"));
}

/// `pam_prompt` from inside libpam: one message, and its log line when
/// the conversation fails.
fn message(h: &mut Handle, style: u32, text: &str) -> Result<Option<oxipam_proto::Secret>, c_int> {
    let reply = one_message(h, style, text.as_bytes());
    if reply.is_err() {
        pam_log(Some(h), libc::LOG_ERR, "conversation failed");
    }
    reply
}

fn token_ptr(h: &Handle, old: bool) -> *const c_char {
    h.host
        .as_ref()
        .and_then(|x| if old { x.oldauthtok.as_ref() } else { x.authtok.as_ref() })
        .map_or(ptr::null(), |c| c.as_ptr())
}

/// `pam_get_authtok_internal` (`pam_get_authtok.c`).
fn get_authtok(h: &mut Handle, item: c_int, prompt: Option<String>, verify: bool) -> Result<*const c_char, c_int> {
    let Some(host) = h.host.as_mut() else { return Err(SYSTEM_ERR) };
    let old = match item {
        PAM_AUTHTOK => false,
        PAM_OLDAUTHTOK => true,
        _ => return Err(PamCode::BadItem.as_i32()),
    };
    let mut chpass = 0;
    let mut authtok_type = String::new();
    if host.op == oxipam_proto::Op::Chauthtok {
        if !old {
            chpass = if verify { 2 } else { 1 };
        }
        match host.option("authtok_type") {
            Some(t) => {
                h.items.authtok_type = Some(CString::new(t.clone()).unwrap_or_default());
                authtok_type = t;
            }
            None => {
                authtok_type = h.items.authtok_type.as_ref().map(|c| c.to_string_lossy().into_owned()).unwrap_or_default();
            }
        }
    }

    let have = token_ptr(h, old);
    if !have.is_null() {
        return Ok(have);
    }
    let Some(host) = h.host.as_mut() else { return Err(SYSTEM_ERR) };
    if host.option("use_first_pass").is_some() || (chpass > 0 && host.option("use_authtok").is_some()) {
        return Err(if chpass > 0 { PamCode::AuthtokErr.as_i32() } else { PamCode::AuthErr.as_i32() });
    }

    let sp = if authtok_type.is_empty() { "" } else { " " };
    let (first, second) = if let Some(p) = prompt {
        (p.clone(), (chpass > 1).then(|| format!("Retype {p}")))
    } else if chpass > 0 {
        host.authtok_verified = false;
        (
            format!("New {authtok_type}{sp}password: "),
            (chpass > 1).then(|| format!("Retype new {authtok_type}{sp}password: ")),
        )
    } else if old {
        (format!("Current {authtok_type}{sp}password: "), None)
    } else {
        ("Password: ".to_owned(), None)
    };

    let r1 = message(h, PAM_PROMPT_ECHO_OFF, &first);
    let r2 = match (&r1, &second) {
        (Ok(Some(_)), Some(p2)) => Some(message(h, PAM_PROMPT_ECHO_OFF, p2)),
        _ => None,
    };
    let Ok(Some(resp1)) = r1 else {
        if chpass > 0 {
            let _ = message(h, PAM_ERROR_MSG, "Password change has been aborted.");
        }
        return Err(PamCode::AuthtokErr.as_i32());
    };
    if chpass > 1 {
        match r2 {
            Some(Ok(Some(resp2))) => {
                if resp1.expose() != resp2.expose() {
                    let _ = message(h, PAM_ERROR_MSG, "Sorry, passwords do not match.");
                    return Err(PamCode::TryAgain.as_i32());
                }
            }
            _ => {
                let _ = message(h, PAM_ERROR_MSG, "Password change has been aborted.");
                return Err(PamCode::AuthtokErr.as_i32());
            }
        }
    }
    if let Some(host) = h.host.as_mut() {
        host.set_authtok(old, Some(resp1.expose()));
        if chpass > 1 {
            host.authtok_verified = true;
        }
    }
    Ok(token_ptr(h, old))
}

/// # Safety
/// `pamh` live; `authtok` writable; `prompt` NULL or a C string.
unsafe fn authtok_entry(pamh: *mut Handle, item: c_int, authtok: *mut *const c_char, prompt: *const c_char, verify: bool) -> c_int {
    guard(ABORT, || {
        // SAFETY: per the function contract.
        let Some(h) = (unsafe { handle(pamh) }) else { return SYSTEM_ERR };
        if authtok.is_null() {
            return SYSTEM_ERR;
        }
        let prompt = if prompt.is_null() {
            None
        } else {
            // SAFETY: a non-NULL prompt is a C string.
            Some(unsafe { CStr::from_ptr(prompt) }.to_string_lossy().into_owned())
        };
        match get_authtok(h, item, prompt, verify) {
            Ok(p) => {
                // SAFETY: checked non-NULL.
                unsafe { *authtok = p };
                SUCCESS
            }
            Err(code) => code,
        }
    })
}

/// `pam_get_authtok`: the token, asking for it if the stack has none.
/// Module-only: applications cannot reach the tokens.
///
/// # Safety
/// `pamh` must be a live handle; `authtok` writable; `prompt` NULL or a C
/// string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_get_authtok(
    pamh: *mut Handle,
    item: c_int,
    authtok: *mut *const c_char,
    prompt: *const c_char,
) -> c_int {
    // SAFETY: forwarded contract.
    unsafe { authtok_entry(pamh, item, authtok, prompt, true) }
}

/// `pam_get_authtok_noverify`: as above, but a new password is asked for
/// once only.
///
/// # Safety
/// As for `pam_get_authtok`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_get_authtok_noverify(
    pamh: *mut Handle,
    authtok: *mut *const c_char,
    prompt: *const c_char,
) -> c_int {
    // SAFETY: forwarded contract.
    unsafe { authtok_entry(pamh, PAM_AUTHTOK, authtok, prompt, false) }
}

/// `pam_get_authtok_verify`: ask for the new password a second time.
///
/// # Safety
/// `pamh` must be a live handle; `authtok` must point to the token got
/// from `pam_get_authtok_noverify`; `prompt` NULL or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_get_authtok_verify(
    pamh: *mut Handle,
    authtok: *mut *const c_char,
    prompt: *const c_char,
) -> c_int {
    guard(ABORT, || {
        // SAFETY: per the function contract.
        let Some(h) = (unsafe { handle(pamh) }) else { return SYSTEM_ERR };
        let Some(host) = h.host.as_mut() else { return SYSTEM_ERR };
        if authtok.is_null() || host.op != oxipam_proto::Op::Chauthtok {
            return SYSTEM_ERR;
        }
        if host.authtok_verified {
            // SAFETY: checked non-NULL.
            unsafe { *authtok = token_ptr(h, false) };
            return SUCCESS;
        }
        let text = if prompt.is_null() {
            let t = host
                .option("authtok_type")
                .or_else(|| h.items.authtok_type.as_ref().map(|c| c.to_string_lossy().into_owned()))
                .unwrap_or_default();
            let sp = if t.is_empty() { "" } else { " " };
            format!("Retype new {t}{sp}password: ")
        } else {
            // SAFETY: a non-NULL prompt is a C string.
            format!("Retype {}", unsafe { CStr::from_ptr(prompt) }.to_string_lossy())
        };
        let Ok(Some(resp)) = message(h, PAM_PROMPT_ECHO_OFF, &text) else {
            if let Some(x) = h.host.as_mut() {
                x.set_authtok(false, None);
            }
            let _ = message(h, PAM_ERROR_MSG, "Password change has been aborted.");
            return PamCode::AuthtokErr.as_i32();
        };
        // SAFETY: `*authtok` is the caller's current token, a C string, or NULL.
        let current = unsafe { (*authtok).as_ref().map(|p| CStr::from_ptr(p).to_bytes().to_vec()) };
        if current.as_deref() != Some(resp.expose()) {
            if let Some(x) = h.host.as_mut() {
                x.set_authtok(false, None);
            }
            let _ = message(h, PAM_ERROR_MSG, "Sorry, passwords do not match.");
            return PamCode::TryAgain.as_i32();
        }
        if let Some(x) = h.host.as_mut() {
            x.set_authtok(false, Some(resp.expose()));
            x.authtok_verified = true;
        }
        // SAFETY: checked non-NULL.
        unsafe { *authtok = token_ptr(h, false) };
        SUCCESS
    })
}

// ----- pam_modutil -----

/// Allocate a zeroed scratch block that lives as long as the handle (or is
/// leaked when there is no handle, as Linux-PAM does).
unsafe fn scratch(pamh: *mut Handle, len: usize) -> *mut u8 {
    let mut block = vec![0u64; len.div_ceil(8)].into_boxed_slice();
    let p = block.as_mut_ptr().cast::<u8>();
    // SAFETY: per the callers' contract on `pamh`.
    match unsafe { handle(pamh) } {
        // Moving the Box into the Vec does not move the heap block, so `p`
        // stays valid until pam_end drops the handle.
        Some(h) => h.scratch64.push(block),
        None => std::mem::forget(block),
    }
    p
}

macro_rules! modutil_lookup {
    ($name:ident, $doc:literal, $struct:ty, $key:ty, $call:expr) => {
        #[doc = $doc]
        ///
        /// # Safety
        /// `pamh` NULL or a live handle; a string key must be a C string.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(pamh: *mut Handle, key: $key) -> *mut $struct {
            guard(ptr::null_mut(), || {
                let mut buflen = 1024usize;
                loop {
                    let total = std::mem::size_of::<$struct>() + buflen;
                    // SAFETY: forwarded contract on `pamh`.
                    let block = unsafe { scratch(pamh, total) };
                    let st = block.cast::<$struct>();
                    // SAFETY: `block` has room for the struct and buflen bytes.
                    let buf = unsafe { block.add(std::mem::size_of::<$struct>()) }.cast::<c_char>();
                    let mut result: *mut $struct = ptr::null_mut();
                    // SAFETY: valid struct, buffer and result pointers.
                    let rc = unsafe { $call(key, st, buf, buflen, &mut result) };
                    if rc == libc::ERANGE && buflen < (1 << 20) {
                        buflen *= 4;
                        continue;
                    }
                    return if rc == 0 && !result.is_null() { st } else { ptr::null_mut() };
                }
            })
        }
    };
}

modutil_lookup!(pam_modutil_getpwnam, "`pam_modutil_getpwnam`.", libc::passwd, *const c_char, libc::getpwnam_r);
modutil_lookup!(pam_modutil_getpwuid, "`pam_modutil_getpwuid`.", libc::passwd, uid_t, libc::getpwuid_r);
modutil_lookup!(pam_modutil_getgrnam, "`pam_modutil_getgrnam`.", libc::group, *const c_char, libc::getgrnam_r);
modutil_lookup!(pam_modutil_getgrgid, "`pam_modutil_getgrgid`.", libc::group, gid_t, libc::getgrgid_r);
modutil_lookup!(pam_modutil_getspnam, "`pam_modutil_getspnam`.", libc::spwd, *const c_char, libc::getspnam_r);

unsafe fn in_group(pwd: *const libc::passwd, grp: *const libc::group) -> c_int {
    if pwd.is_null() || grp.is_null() {
        return 0;
    }
    // SAFETY: both come from the lookups above and are valid.
    unsafe {
        if (*pwd).pw_gid == (*grp).gr_gid {
            return 1;
        }
        let mut m = (*grp).gr_mem;
        while !m.is_null() && !(*m).is_null() {
            if libc::strcmp(*m, (*pwd).pw_name) == 0 {
                return 1;
            }
            m = m.add(1);
        }
    }
    0
}

/// `pam_modutil_user_in_group_nam_nam`.
///
/// # Safety
/// `pamh` NULL or live; strings must be C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_user_in_group_nam_nam(pamh: *mut Handle, user: *const c_char, group: *const c_char) -> c_int {
    if user.is_null() || group.is_null() {
        return 0;
    }
    // SAFETY: forwarded contract.
    unsafe { in_group(pam_modutil_getpwnam(pamh, user), pam_modutil_getgrnam(pamh, group)) }
}

/// `pam_modutil_user_in_group_nam_gid`.
///
/// # Safety
/// `pamh` NULL or live; `user` a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_user_in_group_nam_gid(pamh: *mut Handle, user: *const c_char, group: gid_t) -> c_int {
    if user.is_null() {
        return 0;
    }
    // SAFETY: forwarded contract.
    unsafe { in_group(pam_modutil_getpwnam(pamh, user), pam_modutil_getgrgid(pamh, group)) }
}

/// `pam_modutil_user_in_group_uid_nam`.
///
/// # Safety
/// `pamh` NULL or live; `group` a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_user_in_group_uid_nam(pamh: *mut Handle, user: uid_t, group: *const c_char) -> c_int {
    if group.is_null() {
        return 0;
    }
    // SAFETY: forwarded contract.
    unsafe { in_group(pam_modutil_getpwuid(pamh, user), pam_modutil_getgrnam(pamh, group)) }
}

/// `pam_modutil_user_in_group_uid_gid`.
///
/// # Safety
/// `pamh` NULL or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_user_in_group_uid_gid(pamh: *mut Handle, user: uid_t, group: gid_t) -> c_int {
    // SAFETY: forwarded contract.
    unsafe { in_group(pam_modutil_getpwuid(pamh, user), pam_modutil_getgrgid(pamh, group)) }
}

/// `pam_modutil_getlogin`: the application's login name. Modules run in
/// the helper, where `getlogin()` would describe the helper, so the daemon
/// works the name out for the application and sends it along.
///
/// # Safety
/// `pamh` NULL or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_getlogin(pamh: *mut Handle) -> *const c_char {
    guard(ptr::null(), || {
        // SAFETY: per the function contract.
        let Some(host) = (unsafe { handle(pamh) }).and_then(|h| h.host.as_mut()) else {
            // Called by an application: its own login name is the answer.
            // SAFETY: getlogin returns NULL or a static string.
            return unsafe { libc::getlogin() }.cast_const();
        };
        host.login_used = true;
        // Owned by the handle until the next call into a module.
        host.login.as_ref().map_or(ptr::null(), |c| c.as_ptr())
    })
}

/// `pam_modutil_read`: read until `count` bytes, EOF or error.
///
/// # Safety
/// `buffer` must be writable for `count` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_read(fd: c_int, buffer: *mut c_char, count: c_int) -> c_int {
    if buffer.is_null() || count < 0 {
        return -1;
    }
    let mut offset = 0isize;
    while offset < count as isize {
        // SAFETY: the range [offset, count) lies inside the caller's buffer.
        let n = unsafe { libc::read(fd, buffer.offset(offset).cast(), (count as isize - offset) as usize) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return -1;
        }
        if n == 0 {
            break;
        }
        offset += n;
    }
    offset as c_int
}

/// `pam_modutil_write`: write until `count` bytes or error.
///
/// # Safety
/// `buffer` must be readable for `count` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_write(fd: c_int, buffer: *const c_char, count: c_int) -> c_int {
    if buffer.is_null() || count < 0 {
        return -1;
    }
    let mut offset = 0isize;
    while offset < count as isize {
        // SAFETY: the range [offset, count) lies inside the caller's buffer.
        let n = unsafe { libc::write(fd, buffer.offset(offset).cast(), (count as isize - offset) as usize) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return -1;
        }
        if n == 0 {
            break;
        }
        offset += n;
    }
    offset as c_int
}

/// `pam_modutil_audit_write`: a module's own audit record (pam_faillock
/// reports a locked account this way).
///
/// A module running in the helper writes it from the helper: the kernel
/// stamps the record with that process, where Linux-PAM's would carry the
/// application's.
///
/// # Safety
/// `pamh` NULL or live; `message` a string or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_audit_write(pamh: *mut Handle, ty: c_int, message: *const c_char, retval: c_int) -> c_int {
    guard(SYSTEM_ERR, || {
        // SAFETY: per the function contract.
        let Some(h) = (unsafe { handle(pamh) }) else { return SYSTEM_ERR };
        if message.is_null() {
            return SYSTEM_ERR;
        }
        // SAFETY: checked non-NULL; a C string by contract.
        let what = unsafe { CStr::from_ptr(message) }.to_bytes().to_vec();
        // `PAMAUDIT_LOGGED`: this handle has an audit record.
        h.audited = true;
        let item = |c: &Option<std::ffi::CString>| c.as_deref().map(|c| c.to_bytes().to_vec());
        let (user, rhost, tty) = (item(&h.items.user), item(&h.items.rhost), item(&h.items.tty));
        let subject = oxipam_client::audit::Subject { user: user.as_deref(), rhost: rhost.as_deref(), tty: tty.as_deref() };
        let mut complaints = Vec::new();
        let written =
            oxipam_client::audit::module_record(ty as u16, &what, retval, &subject, &mut |line| complaints.push(line.to_owned()));
        for line in complaints {
            pam_log(Some(&mut *h), libc::LOG_CRIT, &line);
        }
        if written { SUCCESS } else { SYSTEM_ERR }
    })
}

/// `pam_modutil_search_key`: value of `key` in a `KEY value` file, as a
/// malloc'd string, or NULL.
///
/// # Safety
/// `file_name` and `key` must be C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_search_key(_pamh: *mut Handle, file_name: *const c_char, key: *const c_char) -> *mut c_char {
    guard(ptr::null_mut(), || {
        if file_name.is_null() || key.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: checked non-NULL; C strings by contract.
        let (file, key) = unsafe { (CStr::from_ptr(file_name), CStr::from_ptr(key)) };
        let Ok(text) = std::fs::read(std::ffi::OsStr::from_bytes(file.to_bytes())) else { return ptr::null_mut() };
        match oxipam_proto::keyfile::search_key(&text, key.to_bytes()).map(CString::new) {
            // SAFETY: strdup of a valid C string.
            Some(Ok(value)) => unsafe { libc::strdup(value.as_ptr()) },
            _ => ptr::null_mut(),
        }
    })
}

/// `pam_modutil_check_user_in_passwd`: is `user_name` in a passwd-format
/// file (default `/etc/passwd`)?
///
/// # Safety
/// `user_name` must be a C string; `file_name` a C string or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_modutil_check_user_in_passwd(_pamh: *mut Handle, user_name: *const c_char, file_name: *const c_char) -> c_int {
    guard(PamCode::ServiceErr.as_i32(), || {
        if user_name.is_null() {
            return PamCode::ServiceErr.as_i32();
        }
        // SAFETY: checked non-NULL; C string by contract.
        let user = unsafe { CStr::from_ptr(user_name) }.to_bytes();
        if user.is_empty() || user.contains(&b':') {
            return PamCode::PermDenied.as_i32();
        }
        let file = if file_name.is_null() {
            "/etc/passwd".to_owned()
        } else {
            // SAFETY: checked non-NULL; C string by contract.
            unsafe { CStr::from_ptr(file_name) }.to_string_lossy().into_owned()
        };
        let Ok(bytes) = std::fs::read(&file) else { return PamCode::ServiceErr.as_i32() };
        let found = bytes
            .split(|b| *b == b'\n')
            .any(|line| line.len() > user.len() && line.starts_with(user) && line[user.len()] == b':');
        if found { SUCCESS } else { PamCode::PermDenied.as_i32() }
    })
}
