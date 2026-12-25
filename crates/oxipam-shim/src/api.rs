//! The application interface: `<security/pam_appl.h>` and the item,
//! environment and delay functions of `_pam_types.h`.

use crate::ffi::{pam_conv, pam_xauth_data};
use crate::guard;
use crate::handle::{Handle, MAGIC};
use libc::{c_char, c_int, c_uint, c_void};
use oxipam_proto::code::RETURN_VALUES;
use oxipam_proto::consts::*;
use oxipam_proto::{Op, PamCode};
use std::ffi::{CStr, CString};
use std::ptr;
use std::sync::OnceLock;

const SUCCESS: c_int = PamCode::Success as c_int;
const SYSTEM_ERR: c_int = PamCode::SystemErr as c_int;
const BUF_ERR: c_int = PamCode::BufErr as c_int;
const PERM_DENIED: c_int = PamCode::PermDenied as c_int;
const BAD_ITEM: c_int = PamCode::BadItem as c_int;
const ABORT: c_int = PamCode::Abort as c_int;

/// Turn the pointer C gave us back into the handle.
///
/// # Safety
/// `pamh` must be NULL or a pointer returned by `pam_start` that has not
/// been passed to `pam_end`, and no other reference to it may be live. The
/// PAM API makes both the caller's responsibility; the magic number catches
/// the common mistakes (wrong pointer, use after `pam_end`).
pub(crate) unsafe fn handle<'a>(pamh: *mut Handle) -> Option<&'a mut Handle> {
    if pamh.is_null() {
        return None;
    }
    // SAFETY: per the function contract.
    let h = unsafe { &mut *pamh };
    if h.magic == MAGIC { Some(h) } else { None }
}

/// # Safety
/// `p` must be NULL or a NUL-terminated string.
unsafe fn opt_bytes<'a>(p: *const c_char) -> Option<&'a [u8]> {
    if p.is_null() {
        None
    } else {
        // SAFETY: per the function contract.
        Some(unsafe { CStr::from_ptr(p) }.to_bytes())
    }
}

unsafe fn start(
    service_name: *const c_char,
    user: *const c_char,
    conv: *const pam_conv,
    confdir: *const c_char,
    pamh: *mut *mut Handle,
) -> c_int {
    if pamh.is_null() || service_name.is_null() || conv.is_null() {
        crate::log_err("pam_start: invalid argument");
        return SYSTEM_ERR;
    }
    // SAFETY: checked non-NULL; the API requires valid pointers.
    let (service, user, confdir, conv) =
        unsafe { (CStr::from_ptr(service_name).to_bytes(), opt_bytes(user), opt_bytes(confdir), *conv) };

    let mut h = Box::new(Handle::new(conv));
    // SAFETY: time(NULL) has no preconditions.
    h.delay_begin = unsafe { libc::time(ptr::null_mut()) } as u32;
    h.confdir = confdir.map(<[u8]>::to_vec);
    if let Err(e) = h.connect() {
        crate::log_err(&format!("pam_start: cannot reach the daemon: {e}"));
        return e.pam_code();
    }
    let started = match h.conn.as_mut() {
        Some(c) => c.start(service, user, confdir),
        None => return ABORT,
    };
    // What libpam logs while it reads the configuration.
    if let Some(c) = h.conn.as_mut() {
        crate::handle::write_down(c);
    }
    match started {
        Ok((token, state)) => {
            h.token = token;
            h.absorb_state(state);
            // SAFETY: `pamh` was checked non-NULL.
            unsafe { *pamh = Box::into_raw(h) };
            SUCCESS
        }
        // The engine said no, and has said why in libpam's words.
        Err(e @ oxipam_client::conn::Error::Refused { .. }) => e.pam_code(),
        Err(e) => {
            crate::log_err(&format!("pam_start: {e}"));
            e.pam_code()
        }
    }
}

/// `pam_start`.
///
/// # Safety
/// Arguments as documented for Linux-PAM's `pam_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_start(
    service_name: *const c_char,
    user: *const c_char,
    pam_conversation: *const pam_conv,
    pamh: *mut *mut Handle,
) -> c_int {
    // SAFETY: forwarded under the same contract.
    guard(ABORT, || unsafe { start(service_name, user, pam_conversation, ptr::null(), pamh) })
}

/// `pam_start_confdir`.
///
/// # Safety
/// Arguments as documented for Linux-PAM's `pam_start_confdir`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_start_confdir(
    service_name: *const c_char,
    user: *const c_char,
    pam_conversation: *const pam_conv,
    confdir: *const c_char,
    pamh: *mut *mut Handle,
) -> c_int {
    // SAFETY: forwarded under the same contract.
    guard(ABORT, || unsafe { start(service_name, user, pam_conversation, confdir, pamh) })
}

/// `pam_end`.
///
/// # Safety
/// `pamh` must come from `pam_start` and must not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_end(pamh: *mut Handle, pam_status: c_int) -> c_int {
    guard(ABORT, || {
        // SAFETY: per the function contract.
        let Some(h) = (unsafe { handle(pamh) }) else { return SYSTEM_ERR };
        if h.in_call {
            return SYSTEM_ERR;
        }
        h.end(pam_status as u32);
        h.magic = 0;
        h.clear_xauth();
        // SAFETY: `pamh` is the Box pam_start leaked; this is its only owner.
        drop(unsafe { Box::from_raw(pamh) });
        SUCCESS
    })
}

unsafe fn stack_call(pamh: *mut Handle, op: Op, flags: c_int) -> c_int {
    guard(ABORT, || {
        // SAFETY: per the caller's contract.
        match unsafe { handle(pamh) } {
            Some(h) => h.call(op, flags as u32),
            None => SYSTEM_ERR,
        }
    })
}

macro_rules! stack_fn {
    ($name:ident, $op:expr) => {
        #[doc = concat!("`", stringify!($name), "`.")]
        ///
        /// # Safety
        /// `pamh` must be a live handle from `pam_start`.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(pamh: *mut Handle, flags: c_int) -> c_int {
            // SAFETY: forwarded under the same contract.
            unsafe { stack_call(pamh, $op, flags) }
        }
    };
}

stack_fn!(pam_authenticate, Op::Authenticate);
stack_fn!(pam_setcred, Op::Setcred);
stack_fn!(pam_acct_mgmt, Op::AcctMgmt);
stack_fn!(pam_open_session, Op::OpenSession);
stack_fn!(pam_close_session, Op::CloseSession);
stack_fn!(pam_chauthtok, Op::Chauthtok);

/// `pam_set_item`.
///
/// # Safety
/// `pamh` must be a live handle; `item` must point to what `item_type`
/// documents (a string, a `struct pam_conv`, a function, a
/// `struct pam_xauth_data`) or be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_set_item(pamh: *mut Handle, item_type: c_int, item: *const c_void) -> c_int {
    guard(ABORT, || {
        // SAFETY: per the function contract.
        let Some(h) = (unsafe { handle(pamh) }) else { return SYSTEM_ERR };
        // SAFETY: string items are NUL-terminated strings or NULL.
        let string = || unsafe { opt_bytes(item.cast()) }.map(|b| CString::new(b).unwrap_or_default());
        match item_type {
            PAM_SERVICE => {
                // Lower case, like the C library; the daemon re-validates.
                h.items.service = string().map(|s| {
                    CString::new(s.as_bytes().to_ascii_lowercase()).unwrap_or_default()
                });
            }
            PAM_USER => {
                h.items.user = string();
                h.fail_user = 0;
            }
            PAM_USER_PROMPT => {
                h.items.user_prompt = string();
                h.fail_user = 0;
            }
            PAM_TTY => h.items.tty = string(),
            PAM_RUSER => h.items.ruser = string(),
            PAM_RHOST => h.items.rhost = string(),
            PAM_XDISPLAY => h.items.xdisplay = string(),
            PAM_AUTHTOK_TYPE => h.items.authtok_type = string(),
            // Applications may not touch the tokens; modules may.
            PAM_AUTHTOK | PAM_OLDAUTHTOK => {
                let current = h.host.as_ref().map(|x| {
                    let slot = if item_type == PAM_OLDAUTHTOK { &x.oldauthtok } else { &x.authtok };
                    slot.as_ref().map_or(ptr::null(), |c| c.as_ptr())
                });
                match current {
                    None => return BAD_ITEM,
                    // TRY_SET: setting an item to itself changes nothing.
                    Some(cur) if !item.is_null() && ptr::eq(cur.cast::<c_void>(), item) => {}
                    Some(_) => {
                        // SAFETY: a token item is a NUL-terminated string or NULL.
                        let new = unsafe { opt_bytes(item.cast()) };
                        if let Some(x) = h.host.as_mut() {
                            x.set_authtok(item_type == PAM_OLDAUTHTOK, new.as_deref());
                        }
                    }
                }
            }
            PAM_CONV => {
                if item.is_null() {
                    crate::modapi::pam_log(Some(h), libc::LOG_ERR, "pam_set_item: attempt to set conv() to NULL");
                    return PERM_DENIED;
                }
                // SAFETY: a PAM_CONV item is a `struct pam_conv`.
                h.conv = unsafe { *item.cast::<pam_conv>() };
            }
            PAM_FAIL_DELAY => h.delay_fn = item,
            PAM_XAUTHDATA => {
                if item.is_null() {
                    return BAD_ITEM;
                }
                if ptr::eq(item.cast::<pam_xauth_data>(), &h.xauth) {
                    return SUCCESS;
                }
                // SAFETY: a PAM_XAUTHDATA item is a `struct pam_xauth_data`
                // whose name is a string and whose data has datalen bytes.
                let (name, data) = unsafe {
                    let x = &*item.cast::<pam_xauth_data>();
                    if x.name.is_null() || x.data.is_null() || x.datalen < 0 {
                        return BUF_ERR;
                    }
                    (
                        CStr::from_ptr(x.name).to_bytes().to_vec(),
                        std::slice::from_raw_parts(x.data.cast::<u8>(), x.datalen as usize).to_vec(),
                    )
                };
                h.set_xauth(&name, &data);
            }
            _ => return BAD_ITEM,
        }
        SUCCESS
    })
}

/// `pam_get_item`.
///
/// # Safety
/// `pamh` must be a live handle; `item` must be NULL or writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_get_item(pamh: *const Handle, item_type: c_int, item: *mut *const c_void) -> c_int {
    guard(ABORT, || {
        // SAFETY: per the function contract. The handle is not mutated.
        let Some(h) = (unsafe { handle(pamh.cast_mut()) }) else { return SYSTEM_ERR };
        if item.is_null() {
            crate::modapi::pam_log(Some(h), libc::LOG_ERR, "pam_get_item: nowhere to place requested item");
            return PERM_DENIED;
        }
        let s = |o: &Option<CString>| o.as_ref().map_or(ptr::null(), |c| c.as_ptr().cast::<c_void>());
        let value: *const c_void = match item_type {
            PAM_SERVICE => s(&h.items.service),
            PAM_USER => s(&h.items.user),
            PAM_USER_PROMPT => s(&h.items.user_prompt),
            PAM_TTY => s(&h.items.tty),
            PAM_RUSER => s(&h.items.ruser),
            PAM_RHOST => s(&h.items.rhost),
            PAM_XDISPLAY => s(&h.items.xdisplay),
            PAM_AUTHTOK_TYPE => s(&h.items.authtok_type),
            PAM_CONV => (&raw const h.conv).cast(),
            PAM_FAIL_DELAY => h.delay_fn,
            PAM_XAUTHDATA => (&raw const h.xauth).cast(),
            PAM_AUTHTOK | PAM_OLDAUTHTOK => match &h.host {
                Some(x) => s(if item_type == PAM_OLDAUTHTOK { &x.oldauthtok } else { &x.authtok }),
                None => {
                    // SAFETY: checked non-NULL above.
                    unsafe { *item = ptr::null() };
                    return BAD_ITEM;
                }
            },
            _ => {
                // SAFETY: checked non-NULL above.
                unsafe { *item = ptr::null() };
                return BAD_ITEM;
            }
        };
        // SAFETY: checked non-NULL above.
        unsafe { *item = value };
        SUCCESS
    })
}

fn strerror_table() -> &'static [CString] {
    static TABLE: OnceLock<Vec<CString>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut v: Vec<CString> =
            PamCode::ALL.iter().map(|c| CString::new(c.strerror()).unwrap_or_default()).collect();
        v.push(CString::new("Unknown PAM error").unwrap_or_default());
        v
    })
}

/// `pam_strerror`.
///
/// # Safety
/// None beyond the C ABI; `pamh` is not used.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_strerror(_pamh: *mut Handle, errnum: c_int) -> *const c_char {
    guard(c"Unknown PAM error".as_ptr(), || {
        let t = strerror_table();
        let i = if (0..RETURN_VALUES as c_int).contains(&errnum) { errnum as usize } else { RETURN_VALUES };
        t[i].as_ptr()
    })
}

/// `pam_putenv`.
///
/// # Safety
/// `pamh` must be a live handle; `name_value` a string or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_putenv(pamh: *mut Handle, name_value: *const c_char) -> c_int {
    guard(ABORT, || {
        // SAFETY: per the function contract.
        let Some(h) = (unsafe { handle(pamh) }) else { return ABORT };
        // SAFETY: per the function contract.
        let Some(nv) = (unsafe { opt_bytes(name_value) }) else {
            crate::modapi::pam_log(Some(h), libc::LOG_ERR, "pam_putenv: no variable indicated");
            return PERM_DENIED;
        };
        let code = h.env.put(nv);
        if code == PamCode::BadItem {
            // The two ways `pam_putenv` refuses an item, in its words.
            if nv.first().is_none_or(|&b| b == b'=') {
                crate::modapi::pam_log(Some(h), libc::LOG_ERR, "pam_putenv: bad variable");
            } else {
                crate::modapi::pam_log(Some(h), libc::LOG_ERR, &format!("pam_putenv: delete non-existent entry; {}", String::from_utf8_lossy(nv)));
            }
        }
        code.as_i32()
    })
}

/// `pam_getenv`.
///
/// # Safety
/// `pamh` must be a live handle; `name` a string or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_getenv(pamh: *mut Handle, name: *const c_char) -> *const c_char {
    guard(ptr::null(), || {
        // SAFETY: per the function contract.
        let Some(h) = (unsafe { handle(pamh) }) else { return ptr::null() };
        // SAFETY: per the function contract.
        match unsafe { opt_bytes(name) } {
            Some(n) => h.env.get(n),
            None => {
                crate::modapi::pam_log(Some(h), libc::LOG_ERR, "pam_getenv: no variable indicated");
                ptr::null()
            }
        }
    })
}

/// `pam_getenvlist`: a malloc'd, NULL-terminated copy for the caller to
/// free.
///
/// # Safety
/// `pamh` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_getenvlist(pamh: *mut Handle) -> *mut *mut c_char {
    guard(ptr::null_mut(), || {
        // SAFETY: per the function contract.
        let Some(h) = (unsafe { handle(pamh) }) else { return ptr::null_mut() };
        let list = h.env.list();
        // SAFETY: calloc of (n + 1) pointers; checked for NULL below.
        let out = unsafe { libc::calloc(list.len() + 1, std::mem::size_of::<*mut c_char>()) }.cast::<*mut c_char>();
        if out.is_null() {
            return ptr::null_mut();
        }
        for (i, s) in list.iter().enumerate() {
            // SAFETY: `s` is a valid C string; `out` has room for i.
            let copy = unsafe { libc::strdup(s.as_ptr()) };
            if copy.is_null() {
                // SAFETY: free what was allocated so far.
                unsafe {
                    for j in 0..i {
                        crate::handle::wipe_free(*out.add(j));
                    }
                    libc::free(out.cast());
                }
                return ptr::null_mut();
            }
            // SAFETY: index within the calloc'd array.
            unsafe { *out.add(i) = copy };
        }
        out
    })
}

/// `pam_fail_delay`.
///
/// # Safety
/// `pamh` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_fail_delay(pamh: *mut Handle, musec_delay: c_uint) -> c_int {
    guard(ABORT, || {
        // SAFETY: per the function contract.
        let Some(h) = (unsafe { handle(pamh) }) else { return SYSTEM_ERR };
        h.delay.request(musec_delay);
        if let Some(x) = h.host.as_mut() {
            // A module's request: the daemon collects the longest.
            x.delay = Some(x.delay.map_or(musec_delay, |d| d.max(musec_delay)));
        }
        SUCCESS
    })
}
