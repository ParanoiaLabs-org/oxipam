//! Native modules. `builtin()` is the registry the daemon starts with.

pub mod env;
pub mod keyinit;
pub mod loginuid;
pub mod limits;
pub mod simple;
pub mod systemd;
pub mod unix;

use crate::host::Registry;
use std::sync::Arc;

/// Every native module, under the name its `.so` has in Linux-PAM.
pub fn builtin() -> Registry {
    let mut r = Registry::empty();
    r.insert("pam_permit", Arc::new(simple::Permit));
    r.insert("pam_deny", Arc::new(simple::Deny));
    r.insert("pam_debug", Arc::new(simple::Debug));
    r.insert("pam_warn", Arc::new(simple::Warn));
    r.insert("pam_rootok", Arc::new(simple::Rootok));
    r.insert("pam_nologin", Arc::new(simple::Nologin));
    r.insert("pam_faildelay", Arc::new(simple::Faildelay));
    r.insert("pam_echo", Arc::new(simple::Echo));
    r.insert("pam_localuser", Arc::new(simple::Localuser));
    r.insert("pam_shells", Arc::new(simple::Shells));
    r.insert("pam_loginuid", Arc::new(loginuid::Loginuid));
    r.insert("pam_umask", Arc::new(simple::Umask));
    r.insert("pam_limits", Arc::new(limits::Limits));
    r.insert("pam_systemd", Arc::new(systemd::Systemd));
    r.insert("pam_env", Arc::new(env::Env));
    r.insert("pam_keyinit", Arc::new(keyinit::Keyinit));
    r.insert("pam_unix", Arc::new(unix::Unix));
    r
}
