//! The C types of `<security/_pam_types.h>`.
#![allow(non_camel_case_types)]

use libc::{c_char, c_int, c_void};

#[repr(C)]
pub struct pam_message {
    pub msg_style: c_int,
    pub msg: *const c_char,
}

#[repr(C)]
pub struct pam_response {
    pub resp: *mut c_char,
    pub resp_retcode: c_int,
}

pub type ConvFn = unsafe extern "C" fn(
    num_msg: c_int,
    msg: *mut *const pam_message,
    resp: *mut *mut pam_response,
    appdata_ptr: *mut c_void,
) -> c_int;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct pam_conv {
    pub conv: Option<ConvFn>,
    pub appdata_ptr: *mut c_void,
}

#[repr(C)]
pub struct pam_xauth_data {
    pub namelen: c_int,
    pub name: *mut c_char,
    pub datalen: c_int,
    pub data: *mut c_char,
}

/// `void (*)(int status, unsigned usec, void *appdata_ptr)`.
pub type DelayFn = unsafe extern "C" fn(c_int, libc::c_uint, *mut c_void);

/// Cleanup callback of `pam_set_data`.
pub type CleanupFn = unsafe extern "C" fn(pamh: *mut crate::handle::Handle, data: *mut c_void, error_status: c_int);

// Layout is ABI. These must hold on every LP64 target.
const _: () = {
    assert!(std::mem::size_of::<pam_message>() == 16);
    assert!(std::mem::size_of::<pam_response>() == 16);
    assert!(std::mem::size_of::<pam_conv>() == 16);
    assert!(std::mem::size_of::<pam_xauth_data>() == 32);
    assert!(std::mem::offset_of!(pam_message, msg) == 8);
    assert!(std::mem::offset_of!(pam_response, resp_retcode) == 8);
    assert!(std::mem::offset_of!(pam_conv, appdata_ptr) == 8);
};
