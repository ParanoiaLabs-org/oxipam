//! `pam_keyinit`: a session keyring of its own for the calling process.
//!
//! Written from a description of what the module does
//! (`docs/specs/pam_keyinit.md`) and from what the compiled module is seen
//! to do in `tests/diff/run.py`, not from its source.
//!
//! The keyring belongs to the application, so everything that touches the
//! kernel happens there: this side works out who the user is and what the
//! arguments ask for, and sends one of two effects. What the application
//! has to remember between calls (the keyring it was given, how many
//! sessions are open, whether `revoke` was ever asked for) is kept next to
//! its handle, in the shim's `effects::Keyring`.

use crate::log::Prio;
use crate::module::{Ctx, Module};
use crate::userdb;
use oxipam_proto::consts::{PAM_DELETE_CRED, PAM_ESTABLISH_CRED};
use oxipam_proto::wire::{
    Effect, KEYRING_FORCE, KEYRING_GID_FAILED, KEYRING_NONE, KEYRING_NOTE_ONLY, KEYRING_REVOKE, KEYRING_SESSION,
    KEYRING_UID_FAILED,
};
use oxipam_proto::PamCode;

pub struct Keyinit;

/// What became of a request to revoke the keyring.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TornDown {
    /// The keyring this module made is revoked.
    Revoked,
    /// There was none to revoke, or none that was to be revoked.
    Nothing,
    /// Revoking failed.
    Failed,
}

/// The `KEYRING_*` bits for the arguments. Only the two words themselves
/// count: `debug` is accepted and does nothing, and anything else,
/// `revoke=1` included, is passed over in silence.
fn flags(args: &[String]) -> u32 {
    args.iter().fold(0, |bits, a| match a.as_str() {
        "force" => bits | KEYRING_FORCE,
        "revoke" => bits | KEYRING_REVOKE,
        _ => bits,
    })
}

impl Keyinit {
    /// Give the calling process a session keyring of its own, for
    /// `pam_setcred(PAM_ESTABLISH_CRED)` and, with `session`, for
    /// `pam_open_session`.
    fn set_up(cx: &mut Ctx<'_>, args: &[String], session: bool) -> PamCode {
        let flags = flags(args) | if session { KEYRING_SESSION } else { 0 };
        let user = match Self::user(cx) {
            Ok(pw) => pw,
            Err(code) => {
                // The compiled module has counted the session and taken
                // note of `revoke` by the time it asks who the user is:
                // a call that fails here still shows in when a later
                // keyring is revoked. So the application is told.
                if flags & (KEYRING_SESSION | KEYRING_REVOKE) != 0 {
                    let _ = cx.apply(Effect::JoinSessionKeyring { uid: 0, gid: 0, flags: flags | KEYRING_NOTE_ONLY });
                }
                return code;
            }
        };
        if !cx.reaches_caller() {
            // Nothing this module may do to an unprivileged caller.
            return PamCode::Ignore;
        }
        // Every way this can fail is a session error. Only not getting
        // the user's ids is logged; what the kernel says about keyrings
        // (a session keyring that has been revoked, say) is not.
        match cx.apply(Effect::JoinSessionKeyring { uid: user.uid, gid: user.gid, flags }) {
            Ok(()) => PamCode::Success,
            Err(result) => {
                if result & KEYRING_GID_FAILED != 0 {
                    cx.log(Prio::Err, &format!("Unable to change GID to {} temporarily", user.gid));
                } else if result & KEYRING_UID_FAILED != 0 {
                    cx.log(Prio::Err, &format!("Unable to change UID to {} temporarily", user.uid));
                }
                PamCode::SessionErr
            }
        }
    }

    /// The account the keyring is for. Without a name the module asks for
    /// one with a prompt of its own, and hands on whatever code that
    /// fails with.
    fn user(cx: &mut Ctx<'_>) -> Result<userdb::Passwd, PamCode> {
        let name = cx.get_user(Some("key user"))?;
        userdb::getpwnam(&cx.host().paths, &name).ok_or_else(|| {
            cx.log(Prio::Notice, &format!("Unable to look up user \"{name}\""));
            PamCode::UserUnknown
        })
    }

    /// Revoke the keyring this module made, if `revoke` was ever asked
    /// for; with `session`, only when this closes the last session. The
    /// arguments of the call that tears down do not matter.
    fn tear_down(cx: &mut Ctx<'_>, session: bool) -> TornDown {
        if !cx.reaches_caller() {
            return TornDown::Nothing;
        }
        let flags = if session { KEYRING_SESSION } else { 0 };
        match cx.apply(Effect::RevokeSessionKeyring { flags }) {
            Ok(()) => TornDown::Revoked,
            Err(KEYRING_NONE) => TornDown::Nothing,
            Err(_) => TornDown::Failed,
        }
    }
}

impl Module for Keyinit {
    fn authenticate(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Ignore
    }

    fn setcred(&self, cx: &mut Ctx<'_>, flags: u32, args: &[String]) -> PamCode {
        if flags & PAM_ESTABLISH_CRED != 0 {
            // What is a session error when a session is opened is a
            // credential error here.
            match Self::set_up(cx, args, false) {
                PamCode::SessionErr => PamCode::CredErr,
                code => code,
            }
        } else if flags & PAM_DELETE_CRED != 0 {
            // Sessions that are still open do not hold this back.
            match Self::tear_down(cx, false) {
                TornDown::Revoked => PamCode::Success,
                TornDown::Nothing => PamCode::Ignore,
                TornDown::Failed => PamCode::CredErr,
            }
        } else {
            // Reinitialising or refreshing credentials: nothing to do,
            // and the arguments are not even looked at.
            PamCode::Ignore
        }
    }

    fn open_session(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        Self::set_up(cx, args, true)
    }

    fn close_session(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        // Whatever happens to the keyring, closing succeeds.
        let _ = Self::tear_down(cx, true);
        PamCode::Success
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn only_the_two_words_count() {
        assert_eq!(flags(&args(&[])), 0);
        assert_eq!(flags(&args(&["force"])), KEYRING_FORCE);
        assert_eq!(flags(&args(&["revoke", "debug"])), KEYRING_REVOKE);
        assert_eq!(flags(&args(&["force", "revoke", "force"])), KEYRING_FORCE | KEYRING_REVOKE);
        assert_eq!(flags(&args(&["nonsense", "revoke=1", "Force", "forced", ""])), 0);
    }
}
