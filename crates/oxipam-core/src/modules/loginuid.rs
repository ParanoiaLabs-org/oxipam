//! `pam_loginuid`: the audit login uid of the calling process.
//!
//! Written from a description of what the module does
//! (`docs/specs/pam_loginuid.md`) and from what the compiled module is
//! seen to do in `tests/diff/run.py`, not from its source.
//!
//! The login uid is the application's, and so is the kernel's answer about
//! an audit daemon, so both are effects: the shim writes
//! `/proc/self/loginuid` and asks the kernel, and this side turns the
//! results into the module's return codes and log lines.

use crate::log::{Prio, strerror};
use crate::module::{Ctx, Module};
use crate::userdb;
use oxipam_proto::wire::{AUDITD_NO_AUDIT, Effect, LOGINUID_NONE, LOGINUID_WRITING};
use oxipam_proto::PamCode;

pub struct Loginuid;

impl Loginuid {
    /// Make the user's uid the login uid of the caller, for
    /// `pam_acct_mgmt` and `pam_open_session` alike.
    fn set(cx: &mut Ctx<'_>, args: &[String]) -> PamCode {
        // Only this word counts; anything else is passed over in silence.
        let require_auditd = args.iter().any(|a| a == "require_auditd");
        let Ok(name) = cx.get_user(None) else {
            cx.log(Prio::Notice, "cannot determine user name");
            return PamCode::SessionErr;
        };
        let Some(user) = userdb::getpwnam(&cx.host().paths, &name) else {
            cx.log(Prio::Notice, &format!("error: login user-name '{name}' does not exist"));
            return PamCode::SessionErr;
        };

        let set = if !cx.reaches_caller() {
            // Nothing this module may do to an unprivileged caller.
            PamCode::Ignore
        } else {
            match cx.apply(Effect::SetLoginUid { uid: user.uid }) {
                Ok(()) => PamCode::Success,
                // No login uid to set: no audit system in the kernel, or a
                // user namespace, where the kernel will not have it.
                Err(LOGINUID_NONE) => PamCode::Ignore,
                // A failure ends it here, `require_auditd` or not.
                Err(result) => {
                    let what = if result & LOGINUID_WRITING != 0 { "Error writing" } else { "Cannot open" };
                    let why = std::io::Error::from_raw_os_error((result & !LOGINUID_WRITING) as i32);
                    cx.log(Prio::Err, &format!("{what} /proc/self/loginuid: {}", strerror(&why)));
                    cx.log(Prio::Err, "set_loginuid failed");
                    return PamCode::SessionErr;
                }
            }
        };

        // Asked also when there was no login uid to set.
        if require_auditd && !Self::auditd_is_there(cx) {
            cx.log(Prio::Err, "required running auditd not detected");
            return PamCode::SessionErr;
        }
        set
    }

    /// What `require_auditd` asks for, as the compiled module reads the
    /// kernel's answers: a daemon that is registered, or no audit system
    /// to have one (a kernel built without audit, a user namespace). The
    /// kernel saying there is none, or not saying, is a no.
    ///
    /// Whoever wants `require_auditd` to stop logins on a kernel without
    /// audit as well takes `AUDITD_NO_AUDIT` out of this line.
    fn auditd_is_there(cx: &mut Ctx<'_>) -> bool {
        matches!(cx.apply(Effect::RequireAuditd), Ok(()) | Err(AUDITD_NO_AUDIT))
    }
}

impl Module for Loginuid {
    fn acct_mgmt(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        Self::set(cx, args)
    }

    fn open_session(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        Self::set(cx, args)
    }

    fn close_session(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
}
