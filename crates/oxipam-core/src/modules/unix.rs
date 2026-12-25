//! pam_unix: passwords and account ageing from `/etc/passwd` and
//! `/etc/shadow`.
//!
//! Follows Linux-PAM 1.7.3 `modules/pam_unix` (`pam_unix_auth.c`,
//! `pam_unix_acct.c`, `pam_unix_passwd.c`, `pam_unix_sess.c`, `support.c`,
//! `passverify.c`), and 1.5.3 where Debian's differs. The C module forks
//! the setuid helper `unix_chkpwd` to read the shadow file; here the daemon
//! reads it directly, and the rule the helper enforces (a non-root caller
//! may only check its own password) is enforced once for all modules in
//! `typestate::guarded_authenticate`. Changing a password needs a
//! `typestate::RootPeer`, and writing the files a `pwfile::Lock`.
//!
//! Not ported: changing passwords with `nis` (left to the C module where
//! there is one), and checking against DES and bigcrypt hashes. Where 1.5.3 would make a new DES hash, which looks
//! at eight characters of the password, this makes a SHA-512 one.

use super::simple::{lax_int, login_defs_value};
use crate::config::Flavor;
use crate::crypt::{self, Scheme, Schemes};
use crate::log::Prio;
use crate::module::{AuthtokItem, Ctx, Item, Module};
use crate::pwfile::{self, Lock};
use crate::userdb::{self, Passwd, Shadow};
use oxipam_proto::consts::*;
use oxipam_proto::{Op, PamCode};

/// Three failures in one transaction turn into `PAM_MAXTRIES`.
const UNIX_MAX_RETRIES: u32 = 3;
const SETCRED_DATA: &str = "unix_setcred_return";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Algo {
    Md5,
    Sha256,
    Sha512,
    Blowfish,
    GostYescrypt,
    Yescrypt,
    /// Only 1.5.3 knows these two.
    Des,
    Bigcrypt,
}

/// A module argument.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Opt {
    Audit,
    Nullok,
    Debug,
    Nodelay,
    UseAuthtok,
    UseFirstPass,
    Shadow,
    LikeAuth,
    BrokenShadow,
    Quiet,
    NoPassExpiry,
    NullResetok,
    Remember,
    Rounds,
    Minlen,
    Algo(Algo),
    /// Known, and handled elsewhere or without a meaning here.
    Other,
    /// Debian's own, for checks that its build never runs: the flag does
    /// not fit in the `unsigned int` it is passed on in.
    Obscure,
}

/// `unix_args`, in its order: the first name an argument starts with is the
/// one it means. `nis` is not here for `Other` alone: see `not_ported`.
const OPTIONS: &[(&str, Opt)] = &[
    ("audit", Opt::Audit),
    ("use_first_pass", Opt::UseFirstPass),
    ("try_first_pass", Opt::Other),
    ("authtok_type=", Opt::Other),
    ("use_authtok", Opt::UseAuthtok),
    ("shadow", Opt::Shadow),
    ("md5", Opt::Algo(Algo::Md5)),
    ("nullok", Opt::Nullok),
    ("debug", Opt::Debug),
    ("nodelay", Opt::Nodelay),
    ("nis", Opt::Other),
    ("bigcrypt", Opt::Algo(Algo::Bigcrypt)),
    ("likeauth", Opt::LikeAuth),
    ("remember=", Opt::Remember),
    ("noreap", Opt::Other),
    ("broken_shadow", Opt::BrokenShadow),
    ("sha256", Opt::Algo(Algo::Sha256)),
    ("sha512", Opt::Algo(Algo::Sha512)),
    ("rounds=", Opt::Rounds),
    ("blowfish", Opt::Algo(Algo::Blowfish)),
    ("minlen=", Opt::Minlen),
    ("quiet", Opt::Quiet),
    ("no_pass_expiry", Opt::NoPassExpiry),
    ("des", Opt::Algo(Algo::Des)),
    ("gost_yescrypt", Opt::Algo(Algo::GostYescrypt)),
    ("yescrypt", Opt::Algo(Algo::Yescrypt)),
    ("nullresetok", Opt::NullResetok),
    ("obscure", Opt::Obscure),
];

fn options(flavor: Flavor) -> impl Iterator<Item = &'static (&'static str, Opt)> {
    OPTIONS.iter().filter(move |(_, o)| {
        flavor == Flavor::Debian || !matches!(o, Opt::Algo(Algo::Des | Algo::Bigcrypt) | Opt::Obscure)
    })
}

/// The option an argument names, and what follows the name.
fn option_of(flavor: Flavor, arg: &str) -> Option<(Opt, &str)> {
    options(flavor).find_map(|(name, opt)| Some((*opt, arg.strip_prefix(name)?)))
}

#[derive(Default)]
struct Ctrl {
    nullok: bool,
    nullresetok: bool,
    nodelay: bool,
    likeauth: bool,
    debug: bool,
    audit: bool,
    quiet: bool,
    broken_shadow: bool,
    no_pass_expiry: bool,
    silent: bool,
    use_first_pass: bool,
    use_authtok: bool,
    shadow: bool,
    algo: Option<Algo>,
    rounds: Option<i32>,
    remember: Option<i32>,
    minlen: i32,
}

/// `_unix_strtoi`: a number, all of it, and no less than `min`.
fn strict_int(s: &str, min: i32) -> Option<i32> {
    s.trim_start().parse::<i32>().ok().filter(|v| *v >= min)
}

/// `_set_ctrl`.
fn parse(cx: &Ctx<'_>, flags: u32, args: &[String]) -> Ctrl {
    let flavor = cx.host().conf.flavor;
    let debian = flavor == Flavor::Debian;
    let changing = cx.op() == Op::Chauthtok;
    // 1.5.3 falls back to DES.
    let mut c = Ctrl {
        silent: flags & PAM_SILENT != 0,
        algo: (!debian).then_some(Algo::Sha512),
        // Debian's patch.
        minlen: if debian { 6 } else { 0 },
        ..Ctrl::default()
    };

    if let Some(val) = login_defs_value(cx, "ENCRYPT_METHOD") {
        let lower = val.to_ascii_lowercase();
        let found = options(flavor).find_map(|(name, o)| match o {
            Opt::Algo(a) if lower.starts_with(name) => Some(*a),
            _ => None,
        });
        match found {
            Some(a) => c.algo = Some(a),
            None => cx.log(Prio::Warning, &format!("unrecognized ENCRYPT_METHOD value [{val}]")),
        }
    }
    // 1.5.3 looks this up before it reads the arguments.
    let sha = |a: Option<Algo>| matches!(a, Some(Algo::Sha256 | Algo::Sha512));
    if debian && changing && sha(c.algo) {
        c.rounds = login_defs_value(cx, "SHA_CRYPT_MAX_ROUNDS").map(|v| lax_int(&v));
    }

    for a in args {
        let Some((opt, value)) = option_of(flavor, a) else {
            cx.log(Prio::Err, &format!("unrecognized option [{a}]"));
            continue;
        };
        // The three with a number, which only a password change takes.
        let number = |name: &str, min: i32| -> Option<i32> {
            if !changing {
                cx.log(Prio::Err, &format!("option {name} not allowed for this module type"));
                None
            } else if debian {
                Some(lax_int(value))
            } else {
                let n = strict_int(value, min);
                if n.is_none() {
                    cx.log(Prio::Err, &format!("option {name} invalid [{value}]"));
                }
                n
            }
        };
        match opt {
            Opt::Audit => c.audit = true,
            Opt::Nullok => c.nullok = true,
            Opt::Debug => c.debug = true,
            Opt::Nodelay => c.nodelay = true,
            Opt::UseAuthtok => c.use_authtok = true,
            Opt::UseFirstPass => c.use_first_pass = true,
            Opt::Shadow => c.shadow = true,
            Opt::LikeAuth => c.likeauth = true,
            Opt::BrokenShadow => c.broken_shadow = true,
            Opt::Quiet => c.quiet = true,
            Opt::NoPassExpiry => c.no_pass_expiry = true,
            Opt::NullResetok => c.nullresetok = true,
            Opt::Algo(a) => c.algo = Some(a),
            Opt::Remember => {
                if let Some(n) = number("remember", -1) {
                    let odd = debian && (n == i32::MIN || n == i32::MAX);
                    c.remember = Some(if odd { -1 } else { n.min(400) });
                }
            }
            Opt::Minlen => c.minlen = number("minlen", 0).unwrap_or(c.minlen),
            Opt::Rounds => c.rounds = number("rounds", 0).or(c.rounds),
            Opt::Other | Opt::Obscure => {}
        }
    }
    if flags & PAM_DISALLOW_NULL_AUTHTOK != 0 {
        c.nullok = false;
    }

    if changing {
        if !debian && c.rounds.is_none() {
            let key = match c.algo {
                Some(Algo::Yescrypt) => Some("YESCRYPT_COST_FACTOR"),
                a if sha(a) => Some("SHA_CRYPT_MAX_ROUNDS"),
                _ => None,
            };
            if let Some((key, val)) = key.and_then(|k| Some((k, login_defs_value(cx, k)?))) {
                c.rounds = strict_int(&val, 0);
                if c.rounds.is_none() {
                    cx.log(Prio::Err, &format!("option {key} invalid [{val}]"));
                }
            }
        }
        // Out of range: 1.5.3 takes the default, 1.7.3 the nearest.
        let within = |lo: i32, hi: i32, n: Option<i32>| match n {
            None => 5,
            Some(n) if debian && !(lo..=hi).contains(&n) => 5,
            Some(n) => n.clamp(lo, hi),
        };
        c.rounds = match c.algo {
            Some(Algo::Yescrypt | Algo::GostYescrypt) => Some(within(3, 11, c.rounds)),
            Some(Algo::Blowfish) => Some(within(4, 31, c.rounds)),
            _ => c.rounds.filter(|n| *n >= 1000 && *n != i32::MAX).map(|n| n.min(9_999_999)),
        };
        if debian && matches!(c.algo, None | Some(Algo::Des | Algo::Bigcrypt)) && c.minlen > 8 {
            cx.log(Prio::Notice, "Password minlen reset to 8 characters");
            c.minlen = 8;
        }
    }
    c.debug |= c.audit;
    c
}

/// What the account files say about a user's password.
enum Stored {
    Unknown,
    /// passwd says "see shadow" but there is no usable shadow entry.
    ShadowMissing,
    Hash(String, Option<Shadow>),
}

/// `is_pwd_shadowed`.
fn is_shadowed(pw: &Passwd) -> bool {
    pw.passwd == "x" || pw.passwd.strip_prefix("##").is_some_and(|n| n == pw.name)
}

fn stored(cx: &Ctx<'_>, name: &str) -> Stored {
    let paths = &cx.host().paths;
    let Some(pw) = userdb::getpwnam(paths, name) else { return Stored::Unknown };
    if !is_shadowed(&pw) {
        return Stored::Hash(pw.passwd, None);
    }
    match userdb::getspnam(paths, name) {
        Ok(Some(sp)) => Stored::Hash(sp.hash.clone(), Some(sp)),
        _ => Stored::ShadowMissing,
    }
}

/// `verify_pwd_hash`.
fn verify_pwd_hash(schemes: &Schemes, p: &[u8], hash: &str, nullok: bool) -> PamCode {
    // strip_hpux_aging: anything after a comma is ageing information.
    let hash = hash.split(',').next().unwrap_or("");
    if p.is_empty() && !nullok {
        PamCode::AuthErr
    } else if hash.is_empty() {
        if p.is_empty() && nullok { PamCode::Success } else { PamCode::AuthErr }
    } else if hash.starts_with('*') || hash.starts_with('!') {
        PamCode::AuthErr
    } else if schemes.verify(p, hash) {
        PamCode::Success
    } else {
        PamCode::AuthErr
    }
}

/// `struct _pam_failed_auth`: what the C module keeps about failed
/// attempts for one user, to report when the transaction ends.
struct Failures {
    /// The user that failed to authenticate; empty if unknown.
    user: String,
    /// The caller's login name.
    name: String,
    uid: u32,
    euid: u32,
    count: u32,
}

/// " user=alice", or nothing: the tail of both failure lines. With the
/// separator before it this gives the two spaces of the C module's line.
fn user_tail(user: &str) -> String {
    if user.is_empty() { String::new() } else { format!(" user={user}") }
}

/// `_cleanup_failures`: at `pam_end`, report the failures after the first.
fn cleanup_failures(data: &(dyn std::any::Any + Send), cx: &crate::tx::EndCtx<'_>) {
    let Some(f) = data.downcast_ref::<Failures>() else { return };
    if cx.silent() || f.count <= 1 {
        return;
    }
    cx.log(
        Prio::Notice,
        &format!(
            "{} more authentication failure{}; logname={} uid={} euid={} tty={} ruser={} rhost={} {}",
            f.count - 1,
            if f.count == 2 { "" } else { "s" },
            f.name,
            f.uid,
            f.euid,
            cx.items.tty.as_deref().unwrap_or(""),
            cx.items.ruser.as_deref().unwrap_or(""),
            cx.items.rhost.as_deref().unwrap_or(""),
            user_tail(&f.user)
        ),
    );
    if f.count > UNIX_MAX_RETRIES {
        cx.log(
            Prio::Notice,
            &format!("service({}) ignoring max retries; {} > {}", cx.service, f.count, UNIX_MAX_RETRIES),
        );
    }
}

pub struct Unix;

impl Unix {
    /// `_unix_verify_password`: is `which` the password of `name`?
    fn verify_password(cx: &mut Ctx<'_>, name: &str, which: AuthtokItem, ctrl: &Ctrl) -> PamCode {
        if !ctrl.nodelay {
            cx.fail_delay(2_000_000);
        }
        // The C module looks at no more than PAM_MAX_RESP_SIZE bytes.
        let pw: Vec<u8> = match cx.authtok(which) {
            Some(s) => s.expose()[..s.len().min(PAM_MAX_RESP_SIZE)].to_vec(),
            None => Vec::new(),
        };
        // The name the failure is recorded under: the C module forgets
        // the name of a user whose record it could not get, unless
        // `audit` is set.
        let mut shown = name;
        let retval = match stored(cx, name) {
            Stored::Unknown => {
                // Burn the time a real check would take, so that unknown
                // and known users are not told apart by timing.
                let _ = crypt::verify(&pw, DUMMY_HASH);
                if ctrl.audit {
                    cx.log(Prio::Notice, &format!("check pass; user ({name}) unknown"));
                } else {
                    shown = "";
                    cx.log(Prio::Notice, "check pass; user unknown");
                }
                PamCode::UserUnknown
            }
            // Both Linux-PAM 1.5.3 and 1.7.3 leave this to unix_chkpwd,
            // which says "cannot retrieve authentication info": a failure
            // like a wrong password, recorded under the user's name.
            Stored::ShadowMissing => {
                let _ = crypt::verify(&pw, DUMMY_HASH);
                PamCode::AuthinfoUnavail
            }
            Stored::Hash(hash, _) => verify_pwd_hash(&cx.host().hashes, &pw, &hash, ctrl.nullok),
        };
        let mut pw = pw;
        zeroize::Zeroize::zeroize(&mut pw);

        let data_name = format!("-UN*X-FAIL-{name}");
        if retval == PamCode::Success {
            cx.remove_data(&data_name);
            return retval;
        }
        let peer = *cx.peer();
        let mut new = Failures {
            user: shown.to_owned(),
            name: cx.login_name().unwrap_or_default(),
            uid: peer.ruid,
            euid: peer.euid,
            count: 1,
        };
        let previous = cx.data::<Failures>(&data_name).map(|f| f.count);
        let retval = match previous {
            Some(n) => {
                new.count = n + 1;
                if new.count >= UNIX_MAX_RETRIES { PamCode::Maxtries } else { retval }
            }
            None => {
                let line = format!(
                    "authentication failure; logname={} uid={} euid={} tty={} ruser={} rhost={} {}",
                    new.name,
                    new.uid,
                    new.euid,
                    cx.item(Item::Tty).unwrap_or(""),
                    cx.item(Item::Ruser).unwrap_or(""),
                    cx.item(Item::Rhost).unwrap_or(""),
                    user_tail(&new.user)
                );
                cx.log(Prio::Notice, &line);
                retval
            }
        };
        cx.set_data_with_cleanup(&data_name, Box::new(new), cleanup_failures);
        retval
    }

    fn auth(cx: &mut Ctx<'_>, flags: u32, args: &[String]) -> PamCode {
        let ctrl = parse(cx, flags, args);
        let name = match cx.get_user(None) {
            Ok(n) => n,
            Err(PamCode::ConvAgain) => return PamCode::Incomplete,
            Err(code) => {
                if ctrl.debug {
                    cx.log(Prio::Debug, "could not obtain username");
                }
                return code;
            }
        };
        if name.starts_with(['-', '+']) {
            cx.log(Prio::Notice, &format!("bad username [{name}]"));
            return PamCode::UserUnknown;
        }

        // A user with an empty password, when that is allowed, gets in
        // without being asked.
        if Self::blank_password(cx, &name, &ctrl) {
            cx.log(Prio::Debug, &format!("user [{name}] has blank password; authenticated without it"));
            return PamCode::Success;
        }

        match cx.get_authtok(AuthtokItem::Authtok, None, true) {
            Ok(()) => {}
            Err(PamCode::ConvAgain) => return PamCode::Incomplete,
            Err(code) => {
                cx.log(Prio::Crit, &format!("auth could not identify password for [{name}]"));
                return code;
            }
        }
        Self::verify_password(cx, &name, AuthtokItem::Authtok, &ctrl)
    }
}

/// Changing passwords.
impl Unix {
    /// `_unix_blankpasswd`: an empty password, where that is allowed.
    fn blank_password(cx: &mut Ctx<'_>, name: &str, ctrl: &Ctrl) -> bool {
        let mut nullok = ctrl.nullok;
        if ctrl.nullresetok && ageing(cx, name).0 == PamCode::NewAuthtokReqd {
            cx.log(Prio::Debug, &format!("user [{name}] has expired blank password, enabling nullok"));
            nullok = true;
        }
        nullok && matches!(stored(cx, name), Stored::Hash(h, _) if h.is_empty())
    }

    fn remark(cx: &mut Ctx<'_>, ctrl: &Ctrl, text: &str) {
        if !ctrl.silent {
            let _ = cx.prompt(PAM_ERROR_MSG, text);
        }
    }

    /// `_unix_verify_shadow`: may this password be changed now?
    fn verify_shadow(cx: &mut Ctx<'_>, name: &str, caller: &Caller) -> PamCode {
        if matches!(stored(cx, name), Stored::Hash(_, None)) {
            return PamCode::Success;
        }
        let verdict = ageing(cx, name).0;
        if verdict == PamCode::UserUnknown {
            return verdict;
        }
        if caller.expired_only {
            return if verdict == PamCode::NewAuthtokReqd { PamCode::Success } else { PamCode::AuthtokErr };
        }
        if caller.is_root || verdict == PamCode::NewAuthtokReqd { PamCode::Success } else { verdict }
    }

    /// `_pam_unix_approve_pass`: is the new password one that may be set?
    /// What to tell the user comes back with the verdict, so that nobody is
    /// talked to while the password files are locked.
    fn approve(cx: &mut Ctx<'_>, name: &str, ctrl: &Ctrl, caller: &Caller) -> Result<(), (PamCode, Option<&'static str>)> {
        let new = cx.authtok(AuthtokItem::Authtok).map(|s| s.expose()).filter(|p| !p.is_empty());
        let old = cx.authtok(AuthtokItem::OldAuthtok).map(|s| s.expose());
        let refused = |text| Err((PamCode::AuthtokErr, Some(text)));
        let Some(new) = new.filter(|n| old != Some(*n)) else {
            if ctrl.debug {
                cx.log(Prio::Debug, "bad authentication token");
            }
            return refused(if new.is_none() {
                "No password has been supplied."
            } else {
                "The password has not been changed."
            });
        };
        if new.len() > PAM_MAX_RESP_SIZE {
            return refused("You must choose a shorter password.");
        }
        if caller.is_root {
            return Ok(());
        }
        let short = usize::try_from(ctrl.minlen).is_ok_and(|min| new.len() < min);
        if ctrl.remember.is_some() {
            let path = &cx.host().paths.old_passwords;
            let Ok(text) = std::fs::read(path).map(zeroize::Zeroizing::new) else {
                let line = format!("can't open {} file to check old passwords", path.display());
                cx.log(Prio::Err, &line);
                return Err((PamCode::Abort, None));
            };
            if pwfile::history_of(&text, name).iter().any(|h| crypt::verify(new, h)) {
                return refused("Password has been already used. Choose another.");
            }
        }
        if short { refused("You must choose a longer password.") } else { Ok(()) }
    }

    /// The first pass: who is asking, and may the password be changed?
    fn change_prelim(cx: &mut Ctx<'_>, name: &str, ctrl: &Ctrl, caller: &Caller) -> PamCode {
        if Self::blank_password(cx, name, ctrl) {
            return PamCode::Success;
        }
        if !caller.is_root {
            if !ctrl.silent {
                let told = cx.info(&format!("Changing password for {name}."));
                if told != PamCode::Success {
                    return told;
                }
            }
            if let Err(code) = cx.get_authtok(AuthtokItem::OldAuthtok, None, true) {
                cx.log(Prio::Notice, "password - (old) token not obtained");
                return code;
            }
            let verified = Self::verify_password(cx, name, AuthtokItem::OldAuthtok, ctrl);
            if verified != PamCode::Success {
                return verified;
            }
        }
        let verdict = Self::verify_shadow(cx, name, caller);
        if verdict == PamCode::AuthtokErr {
            if caller.expired_only {
                Self::remark(cx, ctrl, "Your password is not expired.");
            } else if !caller.is_root {
                Self::remark(cx, ctrl, "You must wait longer to change your password.");
            }
        }
        verdict
    }

    /// The second pass: the new password, and setting it.
    fn change_update(cx: &mut Ctx<'_>, name: &str, ctrl: &Ctrl, caller: &Caller) -> PamCode {
        // use_authtok and use_first_pass take the password an earlier module
        // asked for, and there is no point in trying that twice.
        let tries = if ctrl.use_authtok || ctrl.use_first_pass { 1 } else { MAX_PASSWD_TRIES };
        let mut refusal = PamCode::AuthtokErr;
        let mut approved = false;
        for _ in 0..tries {
            // `use_authtok` alone is known to get_authtok already.
            if let Err(code) = cx.get_authtok(AuthtokItem::Authtok, None, true) {
                if ctrl.debug {
                    cx.log(Prio::Err, "password - new password not obtained");
                }
                return code;
            }
            match Self::approve(cx, name, ctrl, caller) {
                Ok(()) => {
                    approved = true;
                    break;
                }
                Err((code, text)) => {
                    if let Some(text) = text {
                        Self::remark(cx, ctrl, text);
                    }
                    cx.set_authtok(AuthtokItem::Authtok, None);
                    refusal = code;
                }
            }
        }
        if !approved {
            cx.log(Prio::Notice, "new password not acceptable");
            return refusal;
        }

        let lock_path = cx.host().paths.password_lock.clone();
        let Ok(lock) = Lock::acquire(&lock_path, LOCK_PATIENCE) else { return PamCode::AuthtokLockBusy };

        // Everything again, now that nobody else can change the files.
        if cx.authtok(AuthtokItem::OldAuthtok).is_some() {
            let verified = Self::verify_password(cx, name, AuthtokItem::OldAuthtok, ctrl);
            if verified != PamCode::Success {
                cx.log(Prio::Notice, "user password changed by another process");
                return verified;
            }
        }
        let verdict = Self::verify_shadow(cx, name, caller);
        if verdict != PamCode::Success {
            cx.log(Prio::Notice, "user shadow entry expired");
            return verdict;
        }
        if let Err((code, text)) = Self::approve(cx, name, ctrl, caller) {
            drop(lock);
            if let Some(text) = text {
                Self::remark(cx, ctrl, text);
            }
            cx.log(Prio::Notice, "new password not acceptable 2");
            return code;
        }

        let cost = |n: Option<i32>| n.and_then(|n| u8::try_from(n).ok()).unwrap_or(5);
        let rounds = ctrl.rounds.and_then(|n| u32::try_from(n).ok());
        let (scheme, called) = match ctrl.algo {
            Some(Algo::Yescrypt) => (Scheme::Yescrypt(cost(ctrl.rounds)), "yescrypt"),
            Some(Algo::Blowfish) => (Scheme::Bcrypt(cost(ctrl.rounds)), "blowfish"),
            Some(Algo::Sha256) => (Scheme::Sha256(rounds), "sha256"),
            Some(Algo::Sha512) => (Scheme::Sha512(rounds), "sha512"),
            Some(Algo::Md5) => (Scheme::Md5, "md5"),
            // See the top of this file.
            None | Some(Algo::Des | Algo::Bigcrypt) => (Scheme::Sha512(None), "sha512"),
            Some(Algo::GostYescrypt) => (Scheme::GostYescrypt(cost(ctrl.rounds)), "gost_yescrypt"),
        };
        let new = cx.authtok(AuthtokItem::Authtok).map(|s| s.expose()).unwrap_or_default();
        let Some(hash) = cx.host().hashes.hash(new, scheme) else {
            cx.log(Prio::Err, &format!("Algo {called} not supported by the crypto backend."));
            cx.log(Prio::Crit, "crypt() failure or out of memory for password");
            return PamCode::BufErr;
        };
        Self::set_password(cx, &lock, name, &hash, ctrl)
    }

    /// `_do_setpass`.
    fn set_password(cx: &Ctx<'_>, lock: &Lock, name: &str, hash: &str, ctrl: &Ctrl) -> PamCode {
        let paths = &cx.host().paths;
        let Some(pw) = userdb::getpwnam(paths, name) else { return PamCode::AuthtokErr };
        let changed = |what: &str, result: std::io::Result<()>| match result {
            Ok(()) => true,
            // The C module says nothing here, which leaves people guessing.
            Err(e) => {
                cx.log(Prio::Err, &format!("could not change {what}: {e}"));
                false
            }
        };

        let old = cx.authtok(AuthtokItem::OldAuthtok);
        if let (Some(keep), Some(old)) = (ctrl.remember.and_then(|n| u32::try_from(n).ok()), old) {
            // MD5, because that is all Linux-PAM can compare with, and the
            // list has to outlive a switch back. pam_pwhistory keeps the
            // hashes as they were and is the better choice.
            let Some(old_hash) = crypt::hash(old.expose(), Scheme::Md5) else { return PamCode::AuthtokErr };
            let edit = |text: &[u8]| pwfile::history_with(text, name, pw.uid, &old_hash, keep);
            if !changed("the list of old passwords", pwfile::replace(lock, &paths.old_passwords, edit)) {
                return PamCode::AuthtokErr;
            }
        }

        let set_field = |value: &str| {
            changed("/etc/passwd", pwfile::replace(lock, &paths.passwd, |t| pwfile::passwd_with_field(t, name, value)))
        };
        let done = || cx.log(Prio::Notice, &format!("password changed for {name}"));
        if ctrl.shadow || is_shadowed(&pw) {
            let today = (cx.host().now)() / 86_400;
            let edit = |text: &[u8]| pwfile::shadow_with_hash(text, name, hash, today);
            if !changed("/etc/shadow", pwfile::replace(lock, &paths.shadow, edit)) {
                return PamCode::AuthtokErr;
            }
            done();
            if is_shadowed(&pw) {
                return PamCode::Success;
            }
            if !set_field("x") {
                return PamCode::AuthtokErr;
            }
        } else if !set_field(hash) {
            return PamCode::AuthtokErr;
        }
        done();
        PamCode::Success
    }
}

/// Who is changing a password.
struct Caller {
    /// Real uid 0, unless only an expired password is to be changed: need
    /// not know the old password and is not held to the rules.
    is_root: bool,
    /// `PAM_CHANGE_EXPIRED_AUTHTOK`, which 1.5.3 does not check here.
    expired_only: bool,
}

/// The new password is asked for this often.
const MAX_PASSWD_TRIES: u32 = 3;

/// As `lckpwdf(3)`.
const LOCK_PATIENCE: std::time::Duration = std::time::Duration::from_secs(15);

/// `_unix_verify_user`: what the ageing fields say about an account, and
/// the days left where that matters.
fn ageing(cx: &Ctx<'_>, name: &str) -> (PamCode, Option<i64>) {
    match stored(cx, name) {
        Stored::Unknown => (PamCode::UserUnknown, None),
        Stored::Hash(_, None) => (PamCode::Success, None),
        Stored::ShadowMissing => (PamCode::AuthinfoUnavail, None),
        Stored::Hash(_, Some(sp)) => {
            let now = (cx.host().now)();
            // Linux-PAM 1.5.3 run by root reads shadow itself and says
            // this at debug level; otherwise the check happens in
            // unix_chkpwd, which logs under its own name.
            let direct = cx.host().conf.flavor == Flavor::Debian && cx.peer().euid == 0;
            let future = sp.lastchg.is_some_and(|l| l > 0 && ((now / 86_400) as i64) < l);
            let expired = sp.expire.is_some_and(|e| e >= 0 && (now / 86_400) as i64 >= e);
            if direct && future && !expired {
                cx.log(Prio::Debug, &format!("account {name} has password changed in future"));
            }
            check_shadow_expiry(&sp, now)
        }
    }
}

/// A yescrypt hash of a random throwaway string, for timing equalisation.
const DUMMY_HASH: &str = "$y$j9T$abcdefghijklmnop$0Hi8KsZH/hAMRN9Bam6ce3nmi5QAIz3R/KeaXG/c7p9";

/// `check_shadow_expiry`: the verdict and, when a warning or reason
/// applies, the days left.
pub(crate) fn check_shadow_expiry(sp: &Shadow, now_secs: u64) -> (PamCode, Option<i64>) {
    let curdays = (now_secs / 86_400) as i64;
    let f = |v: Option<i64>| v.unwrap_or(-1);
    let (expire, lstchg, max, inact, warn, min) =
        (f(sp.expire), f(sp.lastchg), f(sp.max), f(sp.inact), f(sp.warn), f(sp.min));

    if expire >= 0 && curdays >= expire {
        return (PamCode::AcctExpired, None);
    }
    if lstchg == 0 {
        return (PamCode::NewAuthtokReqd, Some(0));
    }
    if lstchg < 0 {
        return (PamCode::Success, None);
    }
    if curdays < lstchg {
        // Password changed in the future: accepted, as the C module does.
        return (PamCode::Success, None);
    }
    let passed = curdays - lstchg;
    let mut daysleft = None;
    if max >= 0 {
        if inact >= 0 {
            let limit = max.saturating_add(inact);
            if passed >= limit {
                return (PamCode::AuthtokExpired, Some(limit - passed));
            }
        }
        if passed >= max {
            return (PamCode::NewAuthtokReqd, None);
        }
        if warn > 0 {
            let from = if warn > max { -1 } else { max - warn };
            if passed >= from {
                daysleft = Some(max - passed);
            }
        }
    }
    if min > 0 && passed < min {
        // Changed too recently; only matters when changing the password.
        return (PamCode::AuthtokErr, daysleft);
    }
    (PamCode::Success, daysleft)
}

impl Module for Unix {
    /// Changing a password on a NIS server is left to Linux-PAM's code.
    fn not_ported(&self, op: Op, args: &[String]) -> bool {
        op == Op::Chauthtok && args.iter().any(|a| a.starts_with("nis"))
    }

    fn chauthtok(&self, cx: &mut Ctx<'_>, flags: u32, args: &[String]) -> PamCode {
        let mut ctrl = parse(cx, flags, args);
        let expired = flags & PAM_CHANGE_EXPIRED_AUTHTOK != 0;
        let caller = Caller {
            is_root: cx.peer().ruid == 0 && !expired,
            expired_only: expired && cx.host().conf.flavor != Flavor::Debian,
        };
        let name = match cx.get_user(None) {
            Ok(n) => n,
            Err(code) => {
                if ctrl.debug {
                    cx.log(Prio::Debug, "password - could not identify user");
                }
                return code;
            }
        };
        if name.starts_with(['-', '+']) {
            cx.log(Prio::Notice, &format!("bad username [{name}]"));
            return PamCode::UserUnknown;
        }
        if ctrl.debug {
            cx.log(Prio::Debug, &format!("username [{name}] obtained"));
        }
        if userdb::getpwnam(&cx.host().paths, &name).is_none() {
            cx.log(Prio::Debug, &format!("user \"{name}\" does not exist in /etc/passwd"));
            return PamCode::UserUnknown;
        }
        // An empty password is there to be changed.
        ctrl.nullok = true;
        if flags & PAM_PRELIM_CHECK != 0 {
            Self::change_prelim(cx, &name, &ctrl, &caller)
        } else if flags & PAM_UPDATE_AUTHTOK != 0 {
            Self::change_update(cx, &name, &ctrl, &caller)
        } else {
            cx.log(Prio::Crit, "password received unknown request");
            PamCode::Abort
        }
    }

    fn authenticate(&self, cx: &mut Ctx<'_>, flags: u32, args: &[String]) -> PamCode {
        let retval = Self::auth(cx, flags, args);
        // Remembered for setcred (`likeauth`) and acct_mgmt
        // (`no_pass_expiry`).
        cx.set_data(SETCRED_DATA, Box::new(retval));
        retval
    }

    fn setcred(&self, cx: &mut Ctx<'_>, flags: u32, args: &[String]) -> PamCode {
        let ctrl = parse(cx, flags, args);
        if ctrl.likeauth {
            if let Some(code) = cx.data::<PamCode>(SETCRED_DATA).copied() {
                cx.remove_data(SETCRED_DATA);
                return code;
            }
        }
        PamCode::Success
    }

    fn acct_mgmt(&self, cx: &mut Ctx<'_>, flags: u32, args: &[String]) -> PamCode {
        let ctrl = parse(cx, flags, args);
        let Some(name) = cx.user().map(str::to_owned) else {
            cx.log(Prio::Err, &format!("could not identify user (from uid={})", cx.peer().ruid));
            return PamCode::UserUnknown;
        };

        let (mut retval, daysleft) = ageing(cx, &name);
        match retval {
            PamCode::UserUnknown => {
                cx.log(Prio::Err, &format!("could not identify user (from getpwnam({name}))"));
                return retval;
            }
            PamCode::AuthinfoUnavail if ctrl.broken_shadow => retval = PamCode::Success,
            _ => {}
        }

        if ctrl.no_pass_expiry {
            let auth_ok = cx.data::<PamCode>(SETCRED_DATA).is_some_and(|c| *c == PamCode::Success);
            if !auth_ok && matches!(retval, PamCode::NewAuthtokReqd | PamCode::AuthtokExpired) {
                retval = PamCode::Success;
            }
        }

        let remark = |cx: &mut Ctx<'_>, style: u32, text: &str| {
            if !ctrl.silent {
                let _ = cx.prompt(style, text);
            }
        };
        match retval {
            PamCode::AcctExpired => {
                cx.log(Prio::Notice, &format!("account {name} has expired (account expired)"));
                remark(cx, PAM_ERROR_MSG, "Your account has expired; please contact your system administrator.");
            }
            PamCode::NewAuthtokReqd => {
                if daysleft == Some(0) {
                    cx.log(Prio::Notice, &format!("expired password for user {name} (root enforced)"));
                    remark(
                        cx,
                        PAM_ERROR_MSG,
                        "You are required to change your password immediately (administrator enforced).",
                    );
                } else {
                    cx.log(Prio::Debug, &format!("expired password for user {name} (password aged)"));
                    remark(
                        cx,
                        PAM_ERROR_MSG,
                        "You are required to change your password immediately (password expired).",
                    );
                }
            }
            PamCode::AuthtokExpired => {
                cx.log(Prio::Notice, &format!("account {name} has expired (failed to change password)"));
                remark(cx, PAM_ERROR_MSG, "Your account has expired; please contact your system administrator.");
            }
            PamCode::AuthtokErr | PamCode::Success => {
                retval = PamCode::Success;
                if let Some(days) = daysleft.filter(|d| *d >= 0) {
                    cx.log(Prio::Debug, &format!("password for user {name} will expire in {days} days"));
                    let text = if days == 1 {
                        format!("Warning: your password will expire in {days} day.")
                    } else {
                        format!("Warning: your password will expire in {days} days.")
                    };
                    remark(cx, PAM_TEXT_INFO, &text);
                }
            }
            _ => {}
        }
        retval
    }

    fn open_session(&self, cx: &mut Ctx<'_>, flags: u32, args: &[String]) -> PamCode {
        let ctrl = parse(cx, flags, args);
        let Some(user) = cx.user().filter(|u| !u.is_empty()).map(str::to_owned) else {
            cx.log(Prio::Err, "open_session - error recovering username");
            return PamCode::SessionErr;
        };
        if !ctrl.quiet {
            let uid = match userdb::getpwnam(&cx.host().paths, &user) {
                Some(pw) => pw.uid.to_string(),
                None => "getpwnam error".to_owned(),
            };
            let by = cx.peer().ruid;
            let login = cx.login_name().unwrap_or_default();
            cx.log(Prio::Info, &format!("session opened for user {user}(uid={uid}) by {login}(uid={by})"));
        }
        PamCode::Success
    }

    fn close_session(&self, cx: &mut Ctx<'_>, flags: u32, args: &[String]) -> PamCode {
        let ctrl = parse(cx, flags, args);
        let Some(user) = cx.user().filter(|u| !u.is_empty()).map(str::to_owned) else {
            cx.log(Prio::Err, "close_session - error recovering username");
            return PamCode::SessionErr;
        };
        if !ctrl.quiet {
            cx.log(Prio::Info, &format!("session closed for user {user}"));
        }
        PamCode::Success
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(lastchg: Option<i64>, min: Option<i64>, max: Option<i64>, warn: Option<i64>, inact: Option<i64>, expire: Option<i64>) -> Shadow {
        Shadow { name: "u".into(), hash: "x".into(), lastchg, min, max, warn, inact, expire }
    }

    const DAY: u64 = 86_400;

    #[test]
    fn expiry_rules() {
        let now = 20_000 * DAY;
        // Nothing set.
        assert_eq!(check_shadow_expiry(&sp(None, None, None, None, None, None), now).0, PamCode::Success);
        // Account expired yesterday / today.
        assert_eq!(check_shadow_expiry(&sp(Some(19_000), None, None, None, None, Some(20_000)), now).0, PamCode::AcctExpired);
        assert_eq!(check_shadow_expiry(&sp(Some(19_000), None, None, None, None, Some(20_001)), now).0, PamCode::Success);
        // Forced change.
        assert_eq!(check_shadow_expiry(&sp(Some(0), None, None, None, None, None), now), (PamCode::NewAuthtokReqd, Some(0)));
        // Aged out.
        assert_eq!(check_shadow_expiry(&sp(Some(19_900), Some(0), Some(90), Some(7), None, None), now).0, PamCode::NewAuthtokReqd);
        // Within the warning window: 85 days passed of 90, 5 left.
        assert_eq!(
            check_shadow_expiry(&sp(Some(19_915), Some(0), Some(90), Some(7), None, None), now),
            (PamCode::Success, Some(5))
        );
        // Past max + inactive.
        assert_eq!(
            check_shadow_expiry(&sp(Some(19_800), Some(0), Some(90), Some(7), Some(30), None), now).0,
            PamCode::AuthtokExpired
        );
        // Changed too recently.
        assert_eq!(check_shadow_expiry(&sp(Some(19_999), Some(7), Some(90), Some(7), None, None), now).0, PamCode::AuthtokErr);
        // Changed in the future.
        assert_eq!(check_shadow_expiry(&sp(Some(20_005), Some(0), Some(90), Some(7), None, None), now).0, PamCode::Success);
    }

    #[test]
    fn hash_rules() {
        let h = "$6$abcdefgh$yIZAF3gQPvtKZO/9qOJKffAKKbtS3ef3qmwyugk4uWVjX8YZf/GV3A8SkFxEPY0T56CcilGrHKLffBsp6dLMG.";
        assert_eq!(verify_pwd_hash(&Schemes::all(), b"correct horse", h, false), PamCode::Success);
        assert_eq!(verify_pwd_hash(&Schemes::all(), b"wrong", h, false), PamCode::AuthErr);
        // Empty password: only with nullok and an empty stored hash.
        assert_eq!(verify_pwd_hash(&Schemes::all(), b"", "", true), PamCode::Success);
        assert_eq!(verify_pwd_hash(&Schemes::all(), b"", "", false), PamCode::AuthErr);
        assert_eq!(verify_pwd_hash(&Schemes::all(), b"x", "", true), PamCode::AuthErr);
        assert_eq!(verify_pwd_hash(&Schemes::all(), b"", h, true), PamCode::AuthErr);
        // Locked.
        assert_eq!(verify_pwd_hash(&Schemes::all(), b"correct horse", &format!("!{h}"), false), PamCode::AuthErr);
        assert_eq!(verify_pwd_hash(&Schemes::all(), b"x", "*", false), PamCode::AuthErr);
    }
}
