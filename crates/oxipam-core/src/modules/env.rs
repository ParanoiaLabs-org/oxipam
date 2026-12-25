//! pam_env: environment variables from `pam_env.conf` and
//! `/etc/environment`.
//!
//! Follows Linux-PAM 1.7.3 `modules/pam_env/pam_env.c` as built without
//! libeconf, and 1.5.3 where Debian's differs. Works on bytes: nothing says
//! these files are UTF-8.
//!
//! Not ported: `user_readenv=1`, which reads a file the user controls. It
//! is deprecated, and better read in the helper, as that user, than here.

use super::simple::lax_int;
use crate::config::Flavor;
use crate::lines;
use crate::log::Prio;
use crate::module::{Ctx, Item, Module};
use crate::userdb;
use oxipam_proto::{Op, PamCode};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

struct Options {
    debug: bool,
    conffile: Option<PathBuf>,
    envfile: Option<PathBuf>,
    readenv: bool,
}

/// `_pam_parse`.
fn parse(cx: &Ctx<'_>, args: &[String]) -> Options {
    let mut o = Options { debug: false, conffile: None, envfile: None, readenv: true };
    let mut user_readenv = false;
    let path = |name: &str, value: &str| {
        if value.is_empty() {
            cx.log(Prio::Err, &format!("{name}= specification missing argument - ignored"));
            None
        } else {
            Some(PathBuf::from(value))
        }
    };
    for a in args {
        if a == "debug" {
            o.debug = true;
        } else if let Some(v) = a.strip_prefix("conffile=") {
            o.conffile = path("conffile", v).or(o.conffile);
        } else if let Some(v) = a.strip_prefix("envfile=") {
            o.envfile = path("envfile", v).or(o.envfile);
        } else if let Some(v) = a.strip_prefix("user_envfile=") {
            path("user_envfile", v);
        } else if let Some(v) = a.strip_prefix("readenv=") {
            o.readenv = lax_int(v) != 0;
        } else if let Some(v) = a.strip_prefix("user_readenv=") {
            user_readenv = lax_int(v) != 0;
        } else {
            cx.log(Prio::Err, &format!("unknown option: {a}"));
        }
    }
    if user_readenv {
        // Only reached where there is no C module to leave it to.
        cx.log(Prio::Err, "user_readenv=1 is not supported here; the user's file is not read");
    }
    o
}

fn text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

/// `read_file`. `None` is `PAM_IGNORE`: the file cannot be opened.
fn read_file(cx: &Ctx<'_>, file: &Path) -> Option<Vec<Vec<u8>>> {
    let Ok(mut f) = std::fs::File::open(file) else {
        cx.log(Prio::Err, &format!("Unable to open env file: {}", file.display()));
        return None;
    };
    let mut content = Vec::new();
    // What can be opened but not read (a directory) is an empty file.
    let _ = f.read_to_end(&mut content);
    Some(match cx.host().conf.flavor {
        Flavor::Debian => lines::assemble_153(&content),
        _ => lines::assemble(&content, None).0,
    })
}

fn blank(b: &u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn ends_word(b: &u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n')
}

/// `strcspn` and `strspn`: where the first byte is that is, or is not, one
/// of a kind.
fn until(s: &[u8], stop: impl Fn(&u8) -> bool) -> usize {
    s.iter().position(stop).unwrap_or(s.len())
}

/// A line of `pam_env.conf`. The two values are `None` when not given (or
/// given as nothing, without quotes).
#[derive(Debug, Default, PartialEq, Eq)]
struct Var {
    name: Vec<u8>,
    default: Option<Vec<u8>>,
    over: Option<Vec<u8>>,
}

/// `_parse_line`: `VARIABLE [DEFAULT=[value]] [OVERRIDE=[value]]`. `Err` is
/// what to log about a bad line.
fn parse_line(line: &[u8]) -> Result<Var, String> {
    let (name, mut rest) = line.split_at(until(line, ends_word));
    let mut var = Var { name: name.to_vec(), ..Var::default() };
    let mut quoted = 0;
    loop {
        let blanks = until(rest, |b| !blank(b));
        if blanks == 0 {
            return Ok(var);
        }
        rest = &rest[blanks..];
        let slot = if let Some(r) = rest.strip_prefix(b"DEFAULT=") {
            rest = r;
            &mut var.default
        } else if let Some(r) = rest.strip_prefix(b"OVERRIDE=") {
            rest = r;
            &mut var.over
        } else {
            return Err(format!("Unrecognized Option: {} - ignoring line", text(rest)));
        };
        let value;
        if let Some(inner) = rest.strip_prefix(b"\"") {
            let Some(end) = inner.iter().position(|b| *b == b'"') else {
                return Err(format!("Unterminated quoted string: {}", text(rest)));
            };
            value = &inner[..end];
            rest = &inner[end + 1..];
            if rest.first().is_some_and(|b| !ends_word(b)) {
                return Err(format!("Quotes must cover the entire string: <{}>", text(inner)));
            }
            quoted += 1;
        } else {
            (value, rest) = rest.split_at(until(rest, ends_word));
        }
        if !value.is_empty() {
            *slot = Some(value.to_vec());
        } else if quoted > 0 {
            // `""` is an empty value. So is a bare `DEFAULT=` after any
            // quoted value on the line, because the C module only counts.
            quoted -= 1;
            *slot = Some(Vec::new());
        }
    }
}

/// `_pam_get_item_byname`.
fn item_by_name(cx: &Ctx<'_>, name: &[u8]) -> Option<Vec<u8>> {
    let item = match name {
        b"PAM_USER" | b"HOME" | b"SHELL" => Item::User,
        b"PAM_USER_PROMPT" => Item::UserPrompt,
        b"PAM_TTY" => Item::Tty,
        b"PAM_RUSER" => Item::Ruser,
        b"PAM_RHOST" => Item::Rhost,
        _ => {
            cx.log(Prio::Err, &format!("Unknown PAM_ITEM: <{}>", text(name)));
            return None;
        }
    };
    let value = cx.item(item)?;
    if !matches!(name, b"HOME" | b"SHELL") {
        return Some(value.as_bytes().to_vec());
    }
    match userdb::getpwnam(&cx.host().paths, value) {
        Some(pw) => Some(if name == b"SHELL" { pw.shell } else { pw.dir }.into_bytes()),
        None => {
            cx.log(Prio::Err, "No such user!?");
            None
        }
    }
}

/// `_expand_arg`: `${VARIABLE}`, `@{PAM_ITEM}` and backslash escapes.
/// `Err` is `PAM_ABORT`.
fn expand(cx: &Ctx<'_>, value: &[u8]) -> Result<Vec<u8>, ()> {
    let old = cx.host().conf.flavor == Flavor::Debian;
    let mut out = Vec::with_capacity(value.len());
    let mut rest = value;
    while let Some((&b, tail)) = rest.split_first() {
        match b {
            b'\\' => {
                rest = tail;
                match tail.first() {
                    Some(c @ (b'$' | b'@')) => {
                        out.push(*c);
                        rest = &tail[1..];
                    }
                    Some(b'\\') if !old => {
                        out.push(b'\\');
                        rest = &tail[1..];
                    }
                    // The backslash goes, what follows is read as usual.
                    Some(c) => cx.log(
                        Prio::Err,
                        &format!("Unrecognized escaped character: <{}> - ignoring", text(std::slice::from_ref(c))),
                    ),
                    // Up to 1.5.3 the line had the string's final NUL in it.
                    None if old => cx.log(Prio::Err, "Unrecognized escaped character: <"),
                    None => cx.log(Prio::Err, "Ignoring backslash at end of string"),
                }
            }
            b'$' | b'@' => {
                let Some(inner) = tail.strip_prefix(b"{") else {
                    let line = format!("Expandable variables must be wrapped in {{}} <{}> - ignoring", text(rest));
                    cx.log(Prio::Err, &line);
                    out.push(b);
                    rest = tail;
                    continue;
                };
                let Some(end) = inner.iter().position(|b| *b == b'}') else {
                    cx.log(Prio::Err, &format!("Unterminated expandable variable: <{}>", text(rest)));
                    return Err(());
                };
                let name = &inner[..end];
                rest = &inner[end + 1..];
                let value = if b == b'$' { cx.getenv_bytes(name).map(<[u8]>::to_vec) } else { item_by_name(cx, name) };
                out.extend(value.unwrap_or_default());
            }
            _ => {
                out.push(b);
                rest = tail;
            }
        }
    }
    Ok(out)
}

/// `_check_var`, `_define_var` and `_undefine_var`.
fn apply(cx: &mut Ctx<'_>, debug: bool, var: Var) -> PamCode {
    let mut value = None;
    for (given, wins) in [(&var.default, false), (&var.over, true)] {
        let Some(given) = given else { continue };
        let Ok(expanded) = expand(cx, given) else { return PamCode::Abort };
        // OVERRIDE only counts when something is left of it.
        if !wins || !expanded.is_empty() {
            value = Some(expanded);
        }
    }
    let mut line = var.name;
    match value {
        Some(value) => {
            line.push(b'=');
            line.extend(value);
            let code = cx.putenv_bytes(&line);
            if debug {
                cx.log(Prio::Debug, &format!("pam_putenv(\"{}\")", text(&line)));
            }
            code
        }
        None => {
            if debug {
                cx.log(Prio::Debug, &format!("remove variable \"{}\"", text(&line)));
            }
            cx.putenv_bytes(&line)
        }
    }
}

/// `_parse_config_file`.
fn config_file(cx: &mut Ctx<'_>, debug: bool, file: Option<&Path>) -> PamCode {
    let paths = &cx.host().paths;
    let file = match file {
        Some(f) => f.to_owned(),
        None => paths.or_vendor(&paths.pam_env_conf, "security/pam_env.conf"),
    };
    let Some(lines) = read_file(cx, &file) else { return PamCode::Ignore };
    // The last line decides, unless something worse than a bad line stops
    // the loop.
    let mut good = true;
    for line in lines {
        match parse_line(&line) {
            Err(complaint) => {
                cx.log(Prio::Err, &complaint);
                good = false;
            }
            Ok(var) => match apply(cx, debug, var) {
                PamCode::Success => good = true,
                PamCode::BadItem => good = false,
                _ => return PamCode::Abort,
            },
        }
    }
    if good { PamCode::Success } else { PamCode::Abort }
}

/// What a line of `/etc/environment` comes to.
#[derive(Debug, PartialEq, Eq)]
enum EnvLine {
    Nothing,
    NoName,
    BadName(Vec<u8>),
    /// `NAME=value`, or `NAME` to delete it.
    Put(Vec<u8>),
}

/// `KEY=value` with a shell's `export` and quotes around the value, but
/// no more of a shell than that.
fn env_line(line: &[u8]) -> EnvLine {
    let key = &line[until(line, |b| !ends_word(b))..];
    if key.first() == Some(&b'#') {
        return EnvLine::Nothing;
    }
    let key = key.strip_prefix(b"export ").unwrap_or(key);
    let key = &key[..until(key, |b| matches!(b, b'\n' | b'#'))];
    let (name, value) = key.split_at(until(key, |b| *b == b'='));
    if name.is_empty() {
        return if value.is_empty() { EnvLine::Nothing } else { EnvLine::NoName };
    }
    if !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
        return EnvLine::BadName(key.to_vec());
    }
    let mut put = key.to_vec();
    if let [b'=', b'"' | b'\'', quoted @ ..] = value {
        put.truncate(name.len() + 1);
        // One quote at the very end goes, whichever it is.
        put.extend_from_slice(match quoted {
            [inner @ .., b'"' | b'\''] => inner,
            all => all,
        });
    }
    EnvLine::Put(put)
}

/// `_parse_env_file`. A file that is not there is no failure.
fn env_file(cx: &mut Ctx<'_>, debug: bool, file: Option<&Path>) -> PamCode {
    let paths = &cx.host().paths;
    let file = paths.or_vendor(file.unwrap_or(&paths.environment), "environment");
    let Some(lines) = read_file(cx, &file) else { return PamCode::Success };
    // The C module prints a file it was not told about as "(null)" only
    // with libeconf; here it always knows.
    let shown = text(file.as_os_str().as_bytes()).into_owned();
    for line in lines {
        let put = match env_line(&line) {
            EnvLine::Nothing => continue,
            EnvLine::NoName => {
                let key = line[until(&line, |b| *b == b'=')..].split(|b| matches!(b, b'\n' | b'#')).next().unwrap_or(b"");
                cx.log(Prio::Err, &format!("missing key name '{}' in {shown}', ignoring", text(key)));
                continue;
            }
            EnvLine::BadName(key) => {
                cx.log(Prio::Err, &format!("non-alphanumeric key '{}' in {shown}', ignoring", text(&key)));
                continue;
            }
            EnvLine::Put(put) => put,
        };
        if !put.contains(&b'=') && cx.getenv_bytes(&put).is_none() {
            continue;
        }
        let code = cx.putenv_bytes(&put);
        if code != PamCode::Success {
            return code;
        }
        if debug {
            cx.log(Prio::Debug, &format!("pam_putenv(\"{}\")", text(&put)));
        }
    }
    PamCode::Success
}

/// `handle_env`.
fn set_up(cx: &mut Ctx<'_>, args: &[String]) -> PamCode {
    let o = parse(cx, args);
    let code = config_file(cx, o.debug, o.conffile.as_deref());
    if o.readenv && code == PamCode::Success {
        return env_file(cx, o.debug, o.envfile.as_deref());
    }
    code
}

pub struct Env;

impl Module for Env {
    fn not_ported(&self, op: Op, args: &[String]) -> bool {
        matches!(op, Op::Setcred | Op::OpenSession)
            && args.iter().rev().find_map(|a| a.strip_prefix("user_readenv=")).is_some_and(|v| lax_int(v) != 0)
    }

    fn authenticate(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Ignore
    }
    fn setcred(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        set_up(cx, args)
    }
    fn open_session(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        set_up(cx, args)
    }
    fn close_session(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
    fn acct_mgmt(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        cx.log(Prio::Notice, "pam_sm_acct_mgmt called inappropriately");
        PamCode::ServiceErr
    }
    fn chauthtok(&self, cx: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        cx.log(Prio::Notice, "pam_sm_chauthtok called inappropriately");
        PamCode::ServiceErr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn var(name: &str, default: Option<&str>, over: Option<&str>) -> Result<Var, String> {
        let v = |s: Option<&str>| s.map(|s| s.as_bytes().to_vec());
        Ok(Var { name: name.into(), default: v(default), over: v(over) })
    }

    #[test]
    fn conf_lines() {
        let p = |s: &str| parse_line(s.as_bytes());
        assert_eq!(p("A\n"), var("A", None, None));
        assert_eq!(p("A DEFAULT=x OVERRIDE=${B}\n"), var("A", Some("x"), Some("${B}")));
        assert_eq!(p("A\tDEFAULT=\"x y\"\n"), var("A", Some("x y"), None));
        // Blanks at the end make a line bad, in the C module too.
        assert!(p("A DEFAULT=x \n").is_err());
        assert_eq!(p("A DEFAULT=\"\"\n"), var("A", Some(""), None));
        assert_eq!(p("A DEFAULT=\n"), var("A", None, None));
        assert_eq!(p("A DEFAULT=\"x\" OVERRIDE=\n"), var("A", Some("x"), Some("")));
        assert_eq!(p("A DEFAULT=1 DEFAULT=2"), var("A", Some("2"), None));
        assert!(p("A B").is_err());
        assert!(p("A DEFAULT=\"x").is_err());
        assert!(p("A DEFAULT=\"x\"y").is_err());
    }

    #[test]
    fn env_lines() {
        let put = |s: &str| EnvLine::Put(s.into());
        assert_eq!(env_line(b"A=1\n"), put("A=1"));
        assert_eq!(env_line(b" export A=\"1 2\"\n"), put("A=1 2"));
        assert_eq!(env_line(b"A='1\"2'\n"), put("A=1\"2"));
        assert_eq!(env_line(b"A=\"1\" \n"), put("A=1\" "));
        assert_eq!(env_line(b"A=\"\n"), put("A="));
        assert_eq!(env_line(b"A=x\"y\"\n"), put("A=x\"y\""));
        assert_eq!(env_line(b"A\n"), put("A"));
        assert_eq!(env_line(b"A=1#2\n"), put("A=1"));
        assert_eq!(env_line(b"\n"), EnvLine::Nothing);
        assert_eq!(env_line(b"=1\n"), EnvLine::NoName);
        assert_eq!(env_line(b"A-B=1\n"), EnvLine::BadName(b"A-B=1".to_vec()));
    }
}
