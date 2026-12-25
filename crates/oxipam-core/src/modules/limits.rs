//! `pam_limits`: resource limits for the session.
//!
//! A port of Linux-PAM 1.7.3's `pam_limits.c`, with one structural change.
//! The C module calls `getrlimit`/`setrlimit` on the process it is loaded
//! into. Here the limits belong to another process, the application, so
//! the starting values are read from its `/proc/<pid>/limits` and the
//! result is returned as effects that the client applies to itself.

use crate::config::Flavor;
use crate::log::Prio;
use crate::module::{Ctx, Module};
use crate::userdb::{self, Passwd};
use oxipam_proto::wire::Effect;
use oxipam_proto::PamCode;
use std::path::{Path, PathBuf};

pub struct Limits;

const NLIMITS: usize = 16;
const INFINITY: u64 = u64::MAX;

const CPU: usize = 0;
const FSIZE: usize = 1;
const DATA: usize = 2;
const STACK: usize = 3;
const CORE: usize = 4;
const RSS: usize = 5;
const NOFILE: usize = 7;
const MEMLOCK: usize = 8;
const AS: usize = 9;
const NICE: usize = 13;

/// Names in `/proc/<pid>/limits`, by resource number.
const PROC_NAMES: [&str; NLIMITS] = [
    "Max cpu time",
    "Max file size",
    "Max data size",
    "Max stack size",
    "Max core file size",
    "Max resident set",
    "Max processes",
    "Max open files",
    "Max locked memory",
    "Max address space",
    "Max file locks",
    "Max pending signals",
    "Max msgqueue size",
    "Max nice priority",
    "Max realtime priority",
    "Max realtime timeout",
];

const ITEM_NAMES: [&str; NLIMITS] = [
    "cpu", "fsize", "data", "stack", "core", "rss", "nproc", "nofile", "memlock", "as", "locks", "sigpending",
    "msgqueue", "nice", "rtprio", "rttime",
];

/// Who set a limit; lower is more specific and wins (`LIMITS_DEF_*`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Source {
    User = 0,
    Group = 1,
    AllGroup = 2,
    All = 3,
    Default = 4,
    Kernel = 5,
    None = 6,
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    supported: bool,
    src_soft: Source,
    src_hard: Source,
    soft: u64,
    hard: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Item {
    Rlimit(usize),
    Login,
    NumSysLogins,
    Priority,
    NoNewPrivs,
}

struct State {
    login_limit: i32,
    login_limit_def: Source,
    numsyslogins: bool,
    priority: i32,
    nonewprivs: bool,
    limits: [Slot; NLIMITS],
    login_group: Option<String>,
    debug: bool,
    utmp_early: bool,
}

const LIMIT_ERR: u8 = 1;
const LOGIN_ERR: u8 = 2;

/// `strtoull(s, &end, 10)`: value and bytes consumed (0 if no digits).
/// Overflow saturates; a minus sign negates modulo 2^64, as in C.
fn strtoull(s: &str) -> (u64, usize, bool) {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && (b[i] == b' ' || (9..=13).contains(&b[i])) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut v: u64 = 0;
    let mut overflow = false;
    while i < b.len() && b[i].is_ascii_digit() {
        v = match v.checked_mul(10).and_then(|x| x.checked_add(u64::from(b[i] - b'0'))) {
            Some(x) => x,
            None => {
                overflow = true;
                u64::MAX
            }
        };
        i += 1;
    }
    if i == start {
        return (0, 0, false);
    }
    if overflow {
        return (u64::MAX, i, true);
    }
    (if neg { v.wrapping_neg() } else { v }, i, false)
}

/// `strtol` clamped to `int`, as `process_limit` does. `None`: no digits.
fn strtoint(s: &str) -> Option<i32> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && (b[i] == b' ' || (9..=13).contains(&b[i])) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut v: i64 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add(i64::from(b[i] - b'0'));
        i += 1;
    }
    if i == start {
        return None;
    }
    let v = if neg { -v } else { v };
    Some(v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Range {
    None,
    One,
    Min,
    MinMax,
}

/// `parse_uid_range`. `Err`: malformed, with what the C module logs at
/// debug level about it, if anything.
fn parse_range(domain: &str) -> Result<(Range, u32, u32), Option<String>> {
    let Some(colon) = domain.find(':') else { return Ok((Range::None, u32::MAX, u32::MAX)) };
    let pmax = &domain[colon + 1..];
    let mut range = domain;
    if range.starts_with('@') || range.starts_with('%') {
        range = &range[1..];
    }
    let mut rv = Range::MinMax;
    let mut min = u32::MAX;
    let mut max = u32::MAX;
    if range.starts_with(':') {
        rv = Range::One;
    } else {
        let (v, used, overflow) = strtoull(range);
        if overflow || used == 0 || range.as_bytes().get(used) != Some(&b':') {
            return Err(Some(format!("wrong min_uid/gid value in '{domain}'")));
        }
        min = v as u32;
    }
    if pmax.is_empty() {
        return if rv == Range::One { Err(None) } else { Ok((Range::Min, min, max)) };
    }
    let (v, used, overflow) = strtoull(pmax);
    if overflow || used == 0 || used != pmax.len() {
        return Err(Some(format!("wrong max_uid/gid value in '{domain}'")));
    }
    max = v as u32;
    if rv == Range::One {
        min = max;
    }
    Ok((rv, min, max))
}

fn read_number(path: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(path).ok()?;
    let line = text.lines().next()?;
    let (v, used, overflow) = strtoull(line);
    (used != 0 && !overflow).then_some(v)
}

/// Parse a `/proc/<pid>/limits` file: (soft, hard) per resource.
fn parse_proc_limits(text: &str) -> [Option<(u64, u64)>; NLIMITS] {
    let value = |s: &str| if s == "unlimited" { INFINITY } else { strtoull(s).0 };
    let mut out = [None; NLIMITS];
    for line in text.lines() {
        for (i, name) in PROC_NAMES.iter().enumerate() {
            if let Some(rest) = line.strip_prefix(name) {
                let mut f = rest.split_whitespace();
                if let (Some(soft), Some(hard)) = (f.next(), f.next()) {
                    out[i] = Some((value(soft), value(hard)));
                }
            }
        }
    }
    out
}

impl State {
    fn log(&self, cx: &Ctx<'_>, prio: Prio, msg: &str) {
        cx.log(prio, msg);
    }

    /// `process_limit`.
    fn process(&mut self, cx: &Ctx<'_>, source: Source, ltype: &str, item: &str, value: &str, nr_open: &Path) {
        if self.debug {
            // `limits_def_names`.
            const NAMES: [&str; 7] = ["USER", "GROUP", "ALLGROUP", "ALL", "DEFAULT", "KERNEL", "NONE"];
            let name = NAMES[source as usize];
            self.log(cx, Prio::Debug, &format!("process_limit: processing {ltype} {item} {value} for {name}"));
        }
        let item_kind = match ITEM_NAMES.iter().position(|n| *n == item) {
            Some(i) => Item::Rlimit(i),
            None => match item {
                "maxlogins" => Item::Login,
                "maxsyslogins" => Item::NumSysLogins,
                "priority" => Item::Priority,
                "nonewprivs" => Item::NoNewPrivs,
                _ => {
                    self.log(cx, Prio::Debug, &format!("unknown limit item '{item}'"));
                    return;
                }
            },
        };
        let (soft, hard) = match ltype {
            "soft" => (true, false),
            "hard" => (false, true),
            "-" => (true, true),
            _ => {
                if !matches!(item_kind, Item::Login | Item::NumSysLogins | Item::NoNewPrivs) {
                    self.log(cx, Prio::Debug, &format!("unknown limit type '{ltype}'"));
                    return;
                }
                (false, false)
            }
        };
        let wrong = |s: &State| {
            s.log(
                cx,
                Prio::Warning,
                &format!("wrong limit value '{value}' for limit item '{item}' of type '{ltype}'"),
            );
        };
        let mut int_value: i32 = 0;
        let mut rlimit: u64 = 0;
        let is_nice = item_kind == Item::Rlimit(NICE);
        if item_kind == Item::NoNewPrivs {
            match value {
                "0" => int_value = 0,
                "1" => int_value = 1,
                _ => wrong(self),
            }
        } else if item_kind != Item::Priority
            && !is_nice
            && matches!(value, "-1" | "-" | "unlimited" | "infinity")
        {
            int_value = -1;
            rlimit = INFINITY;
        } else if matches!(item_kind, Item::Priority | Item::Login | Item::NumSysLogins) || is_nice {
            match strtoint(value) {
                Some(v) => int_value = v,
                None => {
                    wrong(self);
                    return;
                }
            }
        } else {
            let (v, used, _) = strtoull(value);
            if v == 0 && used == 0 {
                wrong(self);
                return;
            }
            rlimit = v;
        }

        // '%' domains are for maxlogins only.
        if matches!(source, Source::All | Source::AllGroup) && item_kind != Item::Login {
            if self.debug {
                self.log(cx, Prio::Debug, "'%' domain valid for maxlogins type only");
            }
            return;
        }

        if let Item::Rlimit(i) = item_kind {
            match i {
                CPU => {
                    if rlimit != INFINITY {
                        rlimit = if rlimit >= INFINITY / 60 { INFINITY } else { rlimit * 60 };
                    }
                }
                FSIZE | DATA | STACK | CORE | RSS | MEMLOCK | AS => {
                    if rlimit != INFINITY {
                        rlimit = if rlimit >= INFINITY / 1024 { INFINITY } else { rlimit * 1024 };
                    }
                }
                NICE => {
                    let n = int_value.clamp(-20, 19);
                    rlimit = (20 - n) as u64;
                }
                NOFILE => {
                    // "unlimited" open files means the kernel's maximum.
                    if rlimit == INFINITY {
                        match read_number(nr_open) {
                            Some(v) => rlimit = v,
                            None => self.log(cx, Prio::Warning, "Cannot set \"nofile\" to a sensible value"),
                        }
                    }
                }
                _ => {}
            }
            let slot = &mut self.limits[i];
            if soft {
                if slot.src_soft < source {
                    return;
                }
                slot.soft = rlimit;
                slot.src_soft = source;
            }
            if hard {
                if slot.src_hard < source {
                    return;
                }
                slot.hard = rlimit;
                slot.src_hard = source;
            }
        } else if item_kind == Item::Priority {
            self.priority = int_value;
        } else if item_kind == Item::NoNewPrivs {
            self.nonewprivs = int_value != 0;
        } else {
            if self.login_limit_def < source {
                return;
            }
            self.numsyslogins = item_kind == Item::NumSysLogins;
            self.login_limit = int_value;
            self.login_limit_def = source;
        }
    }
}

enum Parsed {
    Ok,
    /// A `<domain> -` line applies to this user: no limits at all.
    Ignore,
    ServiceErr,
}

fn in_group_named(cx: &Ctx<'_>, pw: &Passwd, group: &str) -> bool {
    userdb::getgrnam(&cx.host().paths, group).is_some_and(|g| userdb::user_in_group(&cx.host().paths, pw, &g))
}

fn in_group_gid(cx: &Ctx<'_>, pw: &Passwd, gid: u32) -> bool {
    userdb::getgrgid(&cx.host().paths, gid).is_some_and(|g| userdb::user_in_group(&cx.host().paths, pw, &g))
}

/// `parse_config_file`.
fn parse_file(cx: &Ctx<'_>, st: &mut State, file: &Path, pw: &Passwd, explicit: bool) -> Parsed {
    if st.debug {
        cx.log(Prio::Debug, &format!("reading settings from '{}'", file.display()));
    }
    let bytes = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound && !explicit {
                return Parsed::Ok;
            }
            cx.log(
                Prio::Warning,
                &format!("cannot read settings from {}: {}", file.display(), crate::log::strerror(&e)),
            );
            return Parsed::ServiceErr;
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    let nr_open = cx.host().paths.proc.join("sys/fs/nr_open");
    for (lineno, raw) in text.split('\n').enumerate() {
        let line = raw.trim_start_matches(|c: char| c == ' ' || ('\t'..='\r').contains(&c));
        let line = line.split('#').next().unwrap_or("");
        if line.is_empty() {
            continue;
        }
        // split(): three tokens, then the trimmed rest.
        let mut rest = line;
        let mut token = || -> Option<&str> {
            let s = rest.trim_start_matches([' ', '\t']);
            if s.is_empty() {
                rest = s;
                return None;
            }
            let end = s.find([' ', '\t']).unwrap_or(s.len());
            let (tok, tail) = s.split_at(end);
            // strtok_r consumes the delimiter that ended the token.
            rest = tail.get(1..).unwrap_or("");
            Some(tok)
        };
        let domain = token();
        let ltype = token();
        let item = token();
        let value = {
            let v = rest.trim_matches([' ', '\t']);
            (!v.is_empty()).then_some(v)
        };
        let count = [domain.is_some(), ltype.is_some(), item.is_some(), value.is_some()].iter().filter(|x| **x).count();
        let domain = domain.unwrap_or("");
        let ltype = ltype.unwrap_or("").to_ascii_lowercase();

        let (rng, min, max) = match parse_range(domain) {
            Ok(r) => r,
            Err(detail) => {
                if let Some(detail) = detail {
                    cx.log(Prio::Debug, &detail);
                }
                cx.log(Prio::Warning, &format!("invalid uid range '{domain}' - skipped"));
                continue;
            }
        };

        if count == 4 {
            let item = item.unwrap_or("").to_ascii_lowercase();
            let value = value.unwrap_or("").to_ascii_lowercase();
            let apply = |st: &mut State, src: Source| st.process(cx, src, &ltype, &item, &value, &nr_open);
            if pw.name == domain {
                apply(st, Source::User);
            } else if let Some(group) = domain.strip_prefix('@') {
                if st.debug {
                    cx.log(Prio::Debug, &format!("checking if {} is in group {}", pw.name, group));
                }
                let hit = match rng {
                    Range::None => in_group_named(cx, pw, group),
                    Range::One => in_group_gid(cx, pw, max),
                    Range::MinMax => pw.gid <= max && pw.gid >= min,
                    Range::Min => pw.gid >= min,
                };
                if hit {
                    apply(st, Source::Group);
                }
            } else if let Some(group) = domain.strip_prefix('%') {
                if st.debug {
                    cx.log(Prio::Debug, &format!("checking if {} is in group {}", pw.name, group));
                }
                match rng {
                    Range::None => {
                        if domain == "%" {
                            apply(st, Source::All);
                        } else if in_group_named(cx, pw, group) {
                            st.login_group = Some(group.to_owned());
                            apply(st, Source::AllGroup);
                        }
                    }
                    Range::One => {
                        if in_group_gid(cx, pw, max) {
                            st.login_group = userdb::getgrgid(&cx.host().paths, max).map(|g| g.name);
                            apply(st, Source::AllGroup);
                        }
                    }
                    Range::Min | Range::MinMax => {
                        cx.log(Prio::Warning, "range unsupported for %group matching - ignored");
                    }
                }
            } else {
                let hit = match rng {
                    Range::None => {
                        if domain == "*" {
                            apply(st, Source::Default);
                        }
                        false
                    }
                    Range::One => pw.uid == max && pw.uid >= min,
                    Range::MinMax => pw.uid <= max && pw.uid >= min,
                    Range::Min => pw.uid >= min,
                };
                if hit {
                    apply(st, Source::User);
                }
            }
        } else if count == 2 && ltype.starts_with('-') {
            // "<domain> -": this user or group is exempt from all limits.
            let hit = if pw.name == domain {
                true
            } else if let Some(group) = domain.strip_prefix('@') {
                match rng {
                    Range::None => in_group_named(cx, pw, group),
                    Range::One => in_group_gid(cx, pw, max),
                    Range::MinMax => pw.gid <= max && pw.gid >= min,
                    Range::Min => pw.gid >= min,
                }
            } else {
                match rng {
                    Range::None => false,
                    Range::One => pw.uid == max && pw.uid >= min,
                    Range::MinMax => pw.uid <= max && pw.uid >= min,
                    Range::Min => pw.uid >= min,
                }
            };
            if !hit {
                continue;
            }
            if st.debug {
                cx.log(Prio::Debug, &format!("no limits for '{}'", pw.name));
            }
            return Parsed::Ignore;
        } else {
            cx.log(Prio::Warning, &format!("invalid line {} in '{}' - skipped", lineno + 1, file.display()));
        }
    }
    Parsed::Ok
}

/// The `KEY=value` of a logind session record.
fn session_field(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')).map(str::to_owned))
}

/// `check_logins`: 0 fine, `LIMIT_ERR` or `LOGIN_ERR`.
fn check_logins(cx: &Ctx<'_>, st: &State, name: &str, limit: i32) -> u8 {
    if st.debug {
        cx.log(Prio::Debug, &format!("checking logins for '{name}' (maximum of {limit})"));
    }
    if limit < 0 {
        return 0;
    }
    if limit == 0 {
        cx.log(Prio::Warning, &format!("No logins allowed for '{name}'"));
        return LOGIN_ERR;
    }
    let mut count: i64 = if st.utmp_early { 0 } else { 1 };
    let paths = &cx.host().paths;
    let per_user = matches!(st.login_limit_def, Source::User | Source::Group | Source::Default);
    let counts = |user: &str| -> bool {
        if per_user && user != name {
            return false;
        }
        if st.login_limit_def == Source::AllGroup {
            if let Some(group) = &st.login_group {
                let member = userdb::getpwnam(paths, user).is_some_and(|pw| in_group_named(cx, &pw, group));
                if !member {
                    return false;
                }
            }
        }
        true
    };

    if cx.host().conf.flavor == Flavor::Upstream {
        // Built with logind, as nixpkgs and most distributions do.
        if limit == 1 {
            cx.log(Prio::Warning, "Maxlogin limit needs to be 2 or higher with systemd-logind");
            return LIMIT_ERR;
        }
        let records: Vec<String> = match std::fs::read_dir(&paths.logind_sessions) {
            Ok(dir) => dir
                .filter_map(Result::ok)
                .filter(|e| !e.file_name().to_string_lossy().ends_with(".ref"))
                .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                cx.log(Prio::Err, &format!("logind error getting session list: {}", crate::log::strerror(&e)));
                return LIMIT_ERR;
            }
        };
        if !records.is_empty() && !st.numsyslogins {
            for rec in &records {
                let Some(class) = session_field(rec, "CLASS") else { continue };
                if !class.starts_with("user") {
                    continue;
                }
                let Some(user) = session_field(rec, "USER") else {
                    cx.log(Prio::Err, "logind error getting username");
                    return LIMIT_ERR;
                };
                if !counts(&user) {
                    continue;
                }
                count += 1;
                if count > i64::from(limit) {
                    break;
                }
            }
        } else {
            count = records.len() as i64;
        }
    } else {
        // utmp, as Debian's build reads it.
        const RECORD: usize = crate::login::UTMP_RECORD;
        const USER_PROCESS: i16 = 7;
        let data = std::fs::read(&paths.utmp).unwrap_or_default();
        for rec in data.chunks_exact(RECORD) {
            let ut_type = i16::from_ne_bytes([rec[0], rec[1]]);
            let pid = i32::from_ne_bytes([rec[4], rec[5], rec[6], rec[7]]);
            let user_raw = &rec[44..76];
            if ut_type != USER_PROCESS || user_raw[0] == 0 {
                continue;
            }
            if !st.numsyslogins {
                let end = user_raw.iter().position(|b| *b == 0).unwrap_or(user_raw.len());
                let user = String::from_utf8_lossy(&user_raw[..end]).into_owned();
                if !counts(&user) {
                    continue;
                }
                if !paths.proc.join(pid.to_string()).exists() {
                    cx.log(Prio::Info, &format!("Stale utmp entry (pid {pid}) for '{user}' ignored"));
                    continue;
                }
            }
            count += 1;
            if count > i64::from(limit) {
                break;
            }
        }
    }
    if count > i64::from(limit) {
        cx.log(Prio::Notice, &format!("Too many logins (max {limit}) for {name}"));
        return LOGIN_ERR;
    }
    0
}

/// Files of a `limits.d` directory in the order of their names.
fn limits_dir(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|d| {
            d.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    // glob("*.conf") does not match dot files.
                    name.ends_with(".conf") && !name.starts_with('.')
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    files
}

impl Module for Limits {
    fn open_session(&self, cx: &mut Ctx<'_>, _: u32, args: &[String]) -> PamCode {
        let mut conf: Option<PathBuf> = None;
        let mut set_all = false;
        let mut st = State {
            login_limit: -2,
            login_limit_def: Source::None,
            numsyslogins: false,
            priority: 0,
            nonewprivs: false,
            limits: [Slot { supported: false, src_soft: Source::None, src_hard: Source::None, soft: 0, hard: 0 }; NLIMITS],
            login_group: None,
            debug: false,
            utmp_early: false,
        };
        for a in args {
            match a.as_str() {
                "debug" => st.debug = true,
                "utmp_early" => st.utmp_early = true,
                "noaudit" => {}
                "set_all" => set_all = true,
                other => match other.strip_prefix("conf=") {
                    Some(p) => conf = Some(PathBuf::from(p)),
                    None => cx.log(Prio::Err, &format!("unknown option: {other}")),
                },
            }
        }
        let Some(user) = cx.user().map(str::to_owned) else {
            cx.log(Prio::Err, "open_session - error recovering username");
            return PamCode::SessionErr;
        };
        let explicit = conf.is_some();
        let conf = conf.unwrap_or_else(|| cx.host().paths.limits_conf.clone());
        let Some(pw) = userdb::getpwnam(&cx.host().paths, &user) else {
            if st.debug {
                cx.log(Prio::Warning, &format!("open_session username '{user}' does not exist"));
            }
            return PamCode::UserUnknown;
        };

        // init_limits: where the application stands now.
        let proc = cx.host().paths.proc.clone();
        let pid = cx.peer().pid;
        let Ok(current) = std::fs::read_to_string(proc.join(pid.to_string()).join("limits")) else {
            cx.log(Prio::Err, "cannot initialize");
            return PamCode::Abort;
        };
        for (slot, cur) in st.limits.iter_mut().zip(parse_proc_limits(&current)) {
            if let Some((soft, hard)) = cur {
                slot.supported = true;
                slot.soft = soft;
                slot.hard = hard;
            }
        }
        let hard_before: Vec<u64> = st.limits.iter().map(|s| s.hard).collect();
        if set_all {
            match std::fs::read_to_string(proc.join("1/limits")) {
                Ok(text) => {
                    for (i, k) in parse_proc_limits(&text).into_iter().enumerate() {
                        if let Some((soft, hard)) = k {
                            let slot = &mut st.limits[i];
                            slot.soft = soft;
                            slot.hard = hard;
                            slot.src_soft = Source::Kernel;
                            slot.src_hard = Source::Kernel;
                        }
                    }
                }
                Err(e) => cx.log(
                    Prio::Warning,
                    &format!("Could not read /proc/1/limits ({e}), using PAM defaults"),
                ),
            }
        }
        // getpriority() of the application: field 19 of its stat line.
        let stat = std::fs::read_to_string(proc.join(pid.to_string()).join("stat")).unwrap_or_default();
        st.priority = stat
            .rsplit(')')
            .next()
            .and_then(|rest| rest.split_whitespace().nth(16))
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        let current_priority = st.priority;

        let mut parsed = parse_file(cx, &mut st, &conf, &pw, explicit);
        if matches!(parsed, Parsed::Ignore) {
            return PamCode::Success;
        }
        let mut last = conf;
        if matches!(parsed, Parsed::Ok) && !explicit {
            for file in limits_dir(&cx.host().paths.limits_d) {
                parsed = parse_file(cx, &mut st, &file, &pw, false);
                last = file;
                if !matches!(parsed, Parsed::Ok) {
                    break;
                }
            }
            if matches!(parsed, Parsed::Ignore) {
                return PamCode::Success;
            }
        }
        if matches!(parsed, Parsed::ServiceErr) {
            cx.log(Prio::Err, &format!("error parsing the configuration file: '{}' ", last.display()));
            return PamCode::ServiceErr;
        }

        // setup_limits.
        let mut retval = 0u8;
        // The application calls setrlimit and setpriority itself. What the
        // kernel will allow depends on its capabilities, so read them and
        // say now what the kernel would say then: the C module fails the
        // session when a call fails.
        let caps = std::fs::read_to_string(proc.join(pid.to_string()).join("status"))
            .ok()
            .and_then(|t| {
                t.lines()
                    .find_map(|l| l.strip_prefix("CapEff:"))
                    .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
            })
            .unwrap_or(0);
        const CAP_SYS_NICE: u64 = 1 << 23;
        const CAP_SYS_RESOURCE: u64 = 1 << 24;
        let may_raise = caps & CAP_SYS_RESOURCE != 0;
        let nr_open = read_number(&proc.join("sys/fs/nr_open"));
        for (i, slot) in st.limits.iter_mut().enumerate() {
            if !slot.supported || (slot.src_soft == Source::None && slot.src_hard == Source::None) {
                continue;
            }
            if slot.soft > slot.hard {
                slot.soft = slot.hard;
            }
            // Raising a hard limit takes CAP_SYS_RESOURCE, and nobody may
            // set the open-file limit above fs.nr_open.
            let over_nr_open = i == NOFILE && nr_open.is_some_and(|n| slot.hard > n);
            if (slot.hard > hard_before[i] && !may_raise) || over_nr_open {
                cx.log(
                    Prio::Err,
                    &format!("Could not set limit for '{}': Operation not permitted", ITEM_NAMES[i]),
                );
                retval |= LIMIT_ERR;
                continue;
            }
            let (soft, hard) = (slot.soft, slot.hard);
            cx.effect(Effect::SetRlimit { resource: i as u32, soft, hard });
        }
        // Lowering the nice value takes CAP_SYS_NICE, unless the nice
        // limit (as just set) allows it.
        let nice_limit = st.limits[NICE].soft;
        let within_limit = (20 - i64::from(st.priority)) as u64 <= nice_limit && st.limits[NICE].supported;
        if st.priority < current_priority && caps & CAP_SYS_NICE == 0 && !within_limit {
            cx.log(Prio::Err, "Could not set limit for PRIO_PROCESS: Permission denied");
            retval |= LIMIT_ERR;
        } else {
            cx.effect(Effect::SetPriority { nice: st.priority as u32 });
        }

        if pw.uid == 0 {
            // No login limit for root.
        } else if st.login_limit > 0 {
            if check_logins(cx, &st, &pw.name, st.login_limit) == LOGIN_ERR {
                retval |= LOGIN_ERR;
            }
        } else if st.login_limit == 0 {
            retval |= LOGIN_ERR;
        }
        if st.nonewprivs {
            cx.effect(Effect::NoNewPrivs);
        }

        if retval & LOGIN_ERR != 0 {
            cx.error(&format!("There were too many logins for '{}'.", pw.name));
        }
        if retval != 0 { PamCode::PermDenied } else { PamCode::Success }
    }

    fn close_session(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        PamCode::Success
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("alice"), Ok((Range::None, u32::MAX, u32::MAX)));
        assert_eq!(parse_range("1000:2000"), Ok((Range::MinMax, 1000, 2000)));
        assert_eq!(parse_range("@1000:"), Ok((Range::Min, 1000, u32::MAX)));
        assert_eq!(parse_range(":500"), Ok((Range::One, 500, 500)));
        assert_eq!(parse_range("%:500"), Ok((Range::One, 500, 500)));
        assert!(parse_range(":").is_err());
        assert!(parse_range("x:5").is_err());
        assert!(parse_range("5:x").is_err());
        assert!(parse_range("5:6z").is_err());
    }

    #[test]
    fn numbers_like_c() {
        assert_eq!(strtoull("42"), (42, 2, false));
        assert_eq!(strtoull("  7x"), (7, 3, false));
        assert_eq!(strtoull("x"), (0, 0, false));
        assert_eq!(strtoull("-1").0, u64::MAX);
        assert!(strtoull("99999999999999999999999").2);
        assert_eq!(strtoint("-25"), Some(-25));
        assert_eq!(strtoint("99999999999"), Some(i32::MAX));
        assert_eq!(strtoint("abc"), None);
    }

    #[test]
    fn proc_limits() {
        let text = "Limit                     Soft Limit           Hard Limit           Units     \n\
                    Max cpu time              unlimited            unlimited            seconds   \n\
                    Max open files            1024                 524288               files     \n\
                    Max nice priority         0                    0                    \n";
        let l = parse_proc_limits(text);
        assert_eq!(l[CPU], Some((INFINITY, INFINITY)));
        assert_eq!(l[NOFILE], Some((1024, 524288)));
        assert_eq!(l[NICE], Some((0, 0)));
        assert_eq!(l[15], None);
    }
}
