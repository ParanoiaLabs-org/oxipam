//! Small modules: pam_permit, pam_deny, pam_debug, pam_warn, pam_rootok,
//! pam_nologin, pam_faildelay, pam_echo, pam_localuser, pam_shells,
//! pam_umask.
//!
//! Each follows the Linux-PAM 1.7.3 module of the same name; the file under
//! `modules/<name>/` there is the reference for return codes.

use crate::log::Prio;
use crate::module::{Ctx, Item, Module};
use crate::userdb;
use oxipam_proto::consts::*;
use oxipam_proto::wire::Effect;
use oxipam_proto::PamCode;

fn arg<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.iter().find_map(|a| a.strip_prefix(key)?.strip_prefix('='))
}

fn has(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// pam_permit: always succeeds. Authenticate asks for the user name if
/// none is set (and fails if that fails); an empty name becomes `nobody`.
pub struct Permit;

impl Module for Permit {
    fn authenticate(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        match cx.get_user(None) {
            Ok(u) => {
                if u.is_empty() {
                    cx.set_item(Item::User, Some("nobody"));
                }
                PamCode::Success
            }
            Err(code) => code,
        }
    }
    fn setcred(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
    fn acct_mgmt(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
    fn open_session(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
    fn close_session(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
    fn chauthtok(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
}

/// pam_deny: always fails.
pub struct Deny;

impl Module for Deny {
    fn authenticate(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::AuthErr
    }
    fn setcred(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::CredErr
    }
    fn acct_mgmt(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::AuthErr
    }
    fn open_session(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::SessionErr
    }
    fn close_session(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::SessionErr
    }
    fn chauthtok(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::AuthtokErr
    }
}

/// pam_debug: returns whatever its arguments say (`auth=perm_denied`,
/// `cred=success`, ...) and echoes the matching argument through the
/// conversation. This is what the differential tests drive both engines
/// with.
pub struct Debug;

impl Debug {
    fn run(cx: &mut Ctx<'_>, args: &[String], event: &str) -> PamCode {
        // Only the first argument for this event counts.
        let Some(a) = args.iter().find(|a| a.strip_prefix(event).is_some_and(|r| r.starts_with('='))) else {
            return PamCode::Success;
        };
        let value = &a[event.len() + 1..];
        match PamCode::ALL.into_iter().find(|c| c.token() == value) {
            Some(code) => {
                let _ = cx.info(a);
                code
            }
            None => PamCode::Success,
        }
    }
}

impl Module for Debug {
    fn authenticate(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        Self::run(cx, args, "auth")
    }
    fn setcred(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        Self::run(cx, args, "cred")
    }
    fn acct_mgmt(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        Self::run(cx, args, "acct")
    }
    fn open_session(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        Self::run(cx, args, "open_session")
    }
    fn close_session(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        Self::run(cx, args, "close_session")
    }
    fn chauthtok(&self, cx: &mut Ctx<'_>, flags: u32, args: &[String]) -> PamCode {
        if flags & PAM_PRELIM_CHECK != 0 {
            Self::run(cx, args, "prechauthtok")
        } else {
            Self::run(cx, args, "chauthtok")
        }
    }
}

/// pam_warn: logs who is asking and returns `PAM_IGNORE`.
pub struct Warn;

impl Warn {
    fn log(cx: &Ctx<'_>) -> PamCode {
        let line = format!(
            "function=[{}] flags=... service=[{}] terminal=[{}] user=[{}] ruser=[{}] rhost=[{}]",
            cx.op().name(),
            cx.item(Item::Service).unwrap_or("<unknown>"),
            cx.item(Item::Tty).unwrap_or("<unknown>"),
            cx.item(Item::User).unwrap_or("<unknown>"),
            cx.item(Item::Ruser).unwrap_or("<unknown>"),
            cx.item(Item::Rhost).unwrap_or("<unknown>"),
        );
        cx.log(Prio::Notice, &line);
        PamCode::Ignore
    }
}

impl Module for Warn {
    fn authenticate(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::log(cx)
    }
    fn setcred(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::log(cx)
    }
    fn acct_mgmt(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::log(cx)
    }
    fn open_session(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::log(cx)
    }
    fn close_session(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::log(cx)
    }
    fn chauthtok(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::log(cx)
    }
}

/// pam_rootok: succeeds when the caller's real uid is 0.
pub struct Rootok;

impl Rootok {
    fn check(cx: &Ctx<'_>) -> PamCode {
        if cx.peer().ruid == 0 { PamCode::Success } else { PamCode::AuthErr }
    }
}

impl Module for Rootok {
    fn authenticate(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::check(cx)
    }
    fn setcred(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
    fn acct_mgmt(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::check(cx)
    }
    fn chauthtok(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::check(cx)
    }
}

/// pam_nologin: when a nologin file exists, only root gets in; everyone
/// else is shown the file.
pub struct Nologin;

impl Nologin {
    fn check(cx: &mut Ctx<'_>, args: &[String]) -> PamCode {
        let successok = has(args, "successok");
        let ok = if successok { PamCode::Success } else { PamCode::Ignore };
        let user = match cx.get_user(None) {
            Ok(u) => u,
            Err(_) => return PamCode::UserUnknown,
        };
        let custom = arg(args, "file").map(std::path::PathBuf::from);
        let candidates = match custom {
            Some(f) => vec![f],
            None => cx.host().paths.nologin.clone(),
        };
        let Some(text) = candidates.iter().find_map(|p| std::fs::read(p).ok()) else {
            return ok;
        };
        let pw = userdb::getpwnam(&cx.host().paths, &user);
        let is_root = matches!(&pw, Some(p) if p.uid == 0);
        if !text.is_empty() {
            let style = if is_root { PAM_TEXT_INFO } else { PAM_ERROR_MSG };
            let _ = cx.prompt(style, &String::from_utf8_lossy(&text));
        }
        match pw {
            None => PamCode::UserUnknown,
            Some(_) if is_root => ok,
            Some(_) => PamCode::AuthErr,
        }
    }
}

impl Module for Nologin {
    fn authenticate(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        Self::check(cx, args)
    }
    fn setcred(&self, _: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        if has(args, "successok") { PamCode::Success } else { PamCode::Ignore }
    }
    fn acct_mgmt(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        Self::check(cx, args)
    }
}

/// pam_faildelay: `delay=<microseconds>`.
pub struct Faildelay;

impl Module for Faildelay {
    fn authenticate(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        // Without an argument the C module reads FAIL_DELAY (seconds) from
        // login.defs.
        let usec = match arg(args, "delay") {
            Some(v) => match v.parse::<u32>() {
                Ok(n) => Some(n),
                Err(_) => return PamCode::Ignore,
            },
            None => login_defs_value(cx, "FAIL_DELAY")
                .and_then(|v| v.parse::<u32>().ok())
                .map(|s| s.saturating_mul(1_000_000)),
        };
        match usec {
            Some(n) => {
                cx.fail_delay(n);
                PamCode::Success
            }
            None => PamCode::Ignore,
        }
    }
    fn setcred(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Ignore
    }
}

/// `pam_modutil_search_key` on login.defs.
pub(crate) fn login_defs_value(cx: &Ctx<'_>, key: &str) -> Option<String> {
    let text = std::fs::read(&cx.host().paths.login_defs).ok()?;
    oxipam_proto::keyfile::search_key(&text, key.as_bytes()).map(|v| String::from_utf8_lossy(v).into_owned())
}

/// `atoi`, or `strtol` without looking for errors.
pub(crate) fn lax_int(s: &str) -> i32 {
    let s = s.trim_start();
    let end = s.char_indices().find(|(i, c)| !(c.is_ascii_digit() || (*i == 0 && matches!(c, '-' | '+')))).map_or(s.len(), |(i, _)| i);
    s[..end].parse::<i64>().map_or(0, |v| v.clamp(i32::MIN.into(), i32::MAX.into()) as i32)
}

/// pam_echo: print `file=` or the arguments as a message.
pub struct Echo;

impl Echo {
    fn run(cx: &mut Ctx<'_>, flags: u32, args: &[String]) -> PamCode {
        if flags & PAM_SILENT != 0 {
            return PamCode::Success;
        }
        let text = match arg(args, "file") {
            Some(f) => match std::fs::read_to_string(f) {
                Ok(t) => t,
                Err(_) => return PamCode::Ignore,
            },
            None => args.join(" "),
        };
        let expanded = expand_percent(cx, &text);
        cx.info(&expanded)
    }
}

fn expand_percent(cx: &Ctx<'_>, text: &str) -> String {
    let mut out = String::new();
    let mut it = text.chars();
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let item = match it.next() {
            Some('H') => cx.item(Item::Rhost),
            Some('s') => cx.item(Item::Service),
            Some('t') => cx.item(Item::Tty),
            Some('U') => cx.item(Item::Ruser),
            Some('u') => cx.item(Item::User),
            Some('%') => Some("%"),
            Some(other) => {
                out.push('%');
                out.push(other);
                None
            }
            None => None,
        };
        out.push_str(item.unwrap_or(""));
    }
    out
}

impl Module for Echo {
    fn authenticate(&self, cx: &mut Ctx<'_>, f: u32, a: &[String]) -> PamCode {
        Self::run(cx, f, a)
    }
    fn setcred(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Ignore
    }
    fn acct_mgmt(&self, cx: &mut Ctx<'_>, f: u32, a: &[String]) -> PamCode {
        Self::run(cx, f, a)
    }
    fn open_session(&self, cx: &mut Ctx<'_>, f: u32, a: &[String]) -> PamCode {
        Self::run(cx, f, a)
    }
    fn close_session(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Ignore
    }
    fn chauthtok(&self, cx: &mut Ctx<'_>, f: u32, a: &[String]) -> PamCode {
        if f & PAM_PRELIM_CHECK != 0 { Self::run(cx, f, a) } else { PamCode::Ignore }
    }
}

/// pam_localuser: succeeds if the user is in the local passwd file.
pub struct Localuser;

impl Localuser {
    fn check(cx: &mut Ctx<'_>) -> PamCode {
        let user = match cx.get_user(None) {
            Ok(u) => u,
            Err(PamCode::ConvAgain) => return PamCode::Incomplete,
            Err(_) => return PamCode::ServiceErr,
        };
        if userdb::getpwnam(&cx.host().paths, &user).is_some() {
            PamCode::Success
        } else {
            PamCode::PermDenied
        }
    }
}

impl Module for Localuser {
    fn authenticate(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::check(cx)
    }
    fn setcred(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
    fn acct_mgmt(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::check(cx)
    }
    fn open_session(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::check(cx)
    }
    fn close_session(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::check(cx)
    }
    fn chauthtok(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::check(cx)
    }
}

/// pam_shells: the user's shell must be listed in /etc/shells.
pub struct Shells;

impl Shells {
    fn check(cx: &mut Ctx<'_>) -> PamCode {
        let user = match cx.get_user(None) {
            Ok(u) => u,
            Err(_) => return PamCode::ServiceErr,
        };
        let Some(pw) = userdb::getpwnam(&cx.host().paths, &user) else { return PamCode::AuthErr };
        let shell = if pw.shell.is_empty() { "/bin/sh" } else { pw.shell.as_str() };
        let Ok(list) = std::fs::read_to_string(&cx.host().paths.shells) else {
            return PamCode::AuthErr;
        };
        if list.lines().any(|l| l == shell) { PamCode::Success } else { PamCode::AuthErr }
    }
}

impl Module for Shells {
    fn authenticate(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::check(cx)
    }
    fn setcred(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
    fn acct_mgmt(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        Self::check(cx)
    }
}

/// pam_umask: `umask=` argument, else UMASK from login.defs; with
/// `usergroups`, relax group bits when the user's primary group is private.
pub struct Umask;

impl Module for Umask {
    fn open_session(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        let user = match cx.get_user(None) {
            Ok(u) => u,
            Err(_) => return PamCode::SessionErr,
        };
        let Some(pw) = userdb::getpwnam(&cx.host().paths, &user) else {
            return PamCode::UserUnknown;
        };
        let text = arg(args, "umask").map(str::to_owned).or_else(|| login_defs_value(cx, "UMASK"));
        let mut mask = match text.as_deref().map(|t| u32::from_str_radix(t, 8)) {
            Some(Ok(m)) => m & 0o777,
            Some(Err(_)) => return PamCode::SessionErr,
            None => return PamCode::Success,
        };
        let usergroups = has(args, "usergroups")
            || login_defs_value(cx, "USERGROUPS_ENAB").is_some_and(|v| v.eq_ignore_ascii_case("yes"));
        if usergroups && pw.uid != 0 {
            let private = userdb::getgrgid(&cx.host().paths, pw.gid).is_some_and(|g| g.name == pw.name);
            if private {
                mask = (mask & !0o070) | ((mask >> 3) & 0o070);
            }
        }
        cx.effect(Effect::SetUmask { mode: mask });
        PamCode::Success
    }
    fn close_session(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
}
