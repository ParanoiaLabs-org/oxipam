//! `pam_systemd`: register the session with systemd-logind.
//!
//! A port of `src/login/pam_systemd.c` from systemd 258 and later, with one
//! structural change. The C module registers "the process I am loaded
//! into" and reads that process's environment. Here that process is on the
//! other end of a socket, so the session is registered for the peer's
//! process id, pinned by its pidfd inode number where the kernel has one,
//! and the peer's environment is read from `/proc`.
//!
//! What is ported: the module arguments, how type, class, seat and virtual
//! terminal are derived, registration and release over logind's Varlink
//! interface, the `XDG_*` variables, `HOME`, `XDG_RUNTIME_DIR` and
//! `DBUS_SESSION_BUS_ADDRESS`, shell credentials, and the default ambient
//! capability.
//!
//! What is not, and is logged when asked for: registration over D-Bus
//! (logind before 258 has no Varlink interface), `area=`, `inhibit=`,
//! `default-capability-bounding-set=`, per-user settings from JSON user
//! records (accounts here come from `/etc/passwd`, which carries none),
//! resource properties set by `pam_systemd_home`, and the terminal
//! context escape sequence.

use crate::json::Value;
use crate::log::Prio;
use crate::module::{Ctx, Item, Module};
use crate::userdb::{self, Passwd};
use crate::varlink;
use oxipam_proto::wire::Effect;
use oxipam_proto::PamCode;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

pub struct Systemd;

/// `LOGIN_SLOW_BUS_CALL_TIMEOUT_USEC`.
const TIMEOUT: Duration = Duration::from_secs(120);

const CAP_WAKE_ALARM: u32 = 35;

/// Capability names by number (`capability_to_name`).
const CAP_NAMES: [&str; 41] = [
    "cap_chown",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_fowner",
    "cap_fsetid",
    "cap_kill",
    "cap_setgid",
    "cap_setuid",
    "cap_setpcap",
    "cap_linux_immutable",
    "cap_net_bind_service",
    "cap_net_broadcast",
    "cap_net_admin",
    "cap_net_raw",
    "cap_ipc_lock",
    "cap_ipc_owner",
    "cap_sys_module",
    "cap_sys_rawio",
    "cap_sys_chroot",
    "cap_sys_ptrace",
    "cap_sys_pacct",
    "cap_sys_admin",
    "cap_sys_boot",
    "cap_sys_nice",
    "cap_sys_resource",
    "cap_sys_time",
    "cap_sys_tty_config",
    "cap_mknod",
    "cap_lease",
    "cap_audit_write",
    "cap_audit_control",
    "cap_setfcap",
    "cap_mac_override",
    "cap_mac_admin",
    "cap_syslog",
    "cap_wake_alarm",
    "cap_block_suspend",
    "cap_audit_read",
    "cap_perfmon",
    "cap_bpf",
    "cap_checkpoint_restore",
];

/// `user_record_disposition` for a record that declares none.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Disposition {
    Intrinsic,
    System,
    Dynamic,
    Container,
    Foreign,
    Reserved,
    Regular,
}

fn disposition(pw: &Passwd) -> Disposition {
    let uid = pw.uid;
    if uid == 0 || pw.name == "root" || uid == 65534 || pw.name == "nobody" {
        Disposition::Intrinsic
    } else if uid <= 999 {
        Disposition::System
    } else if (61184..=65519).contains(&uid) || (60578..=60705).contains(&uid) {
        // Dynamic users, and the greeter range.
        Disposition::Dynamic
    } else if (0x0008_0000..=0x6FFF_FFFF).contains(&uid) {
        Disposition::Container
    } else if (0x7FFE_0000..=0x7FFE_FFFF).contains(&uid) {
        Disposition::Foreign
    } else if uid > i32::MAX as u32 {
        Disposition::Reserved
    } else {
        Disposition::Regular
    }
}

fn is_root(pw: &Passwd) -> bool {
    pw.uid == 0 || pw.name == "root"
}

/// `parse_boolean`.
fn parse_boolean(v: &str) -> Option<bool> {
    let v = v.to_ascii_lowercase();
    match v.as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

/// `capability_from_name`: a name with or without regard to case, or a
/// number.
fn capability_from_name(name: &str) -> Option<u32> {
    if let Ok(n) = name.parse::<u32>() {
        return (n < 63).then_some(n);
    }
    let lower = name.to_ascii_lowercase();
    CAP_NAMES.iter().position(|c| *c == lower).map(|i| i as u32)
}

/// `is_localhost`.
fn is_localhost(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    matches!(h.as_str(), "localhost" | "localhost." | "localhost.localdomain" | "localhost.localdomain.")
        || h.ends_with(".localhost")
        || h.ends_with(".localhost.")
        || h.ends_with(".localhost.localdomain")
        || h.ends_with(".localhost.localdomain.")
}

/// `skip_dev_prefix`.
fn skip_dev_prefix(tty: &str) -> &str {
    match tty.strip_prefix("/dev/") {
        Some(rest) => rest.trim_start_matches('/'),
        None => tty,
    }
}

/// `vtnr_from_tty`: `tty7` is virtual terminal 7; 1 to 63 are valid.
fn vtnr_from_tty(tty: &str) -> Option<u32> {
    let n: u32 = skip_dev_prefix(tty).strip_prefix("tty")?.parse().ok()?;
    (1..=63).contains(&n).then_some(n)
}

fn display_is_local(display: &str) -> bool {
    let b = display.as_bytes();
    b.first() == Some(&b':') && b.get(1).is_some_and(u8::is_ascii_digit)
}

#[derive(Default)]
struct Args {
    class: Option<String>,
    kind: Option<String>,
    desktop: Option<String>,
    area: Option<String>,
    inhibit: Option<String>,
    debug: bool,
    bounding: Option<u64>,
    ambient: Option<u64>,
}

#[derive(Default, Debug, PartialEq, Eq)]
struct Session {
    service: Option<String>,
    kind: Option<String>,
    class: Option<String>,
    desktop: Option<String>,
    seat: Option<String>,
    vtnr: u32,
    tty: Option<String>,
    display: Option<String>,
    extra_device_access: Vec<String>,
    remote: bool,
    remote_user: Option<String>,
    remote_host: Option<String>,
    incomplete: bool,
}

fn nonempty(s: &Option<String>) -> Option<&str> {
    s.as_deref().filter(|s| !s.is_empty())
}

/// `session_context_mangle`, minus areas. `seat_of_display` stands for
/// `get_seat_from_display`.
fn mangle(c: &mut Session, pw: &Passwd, seat_of_display: &mut dyn FnMut(&str) -> Option<u32>, debug: &mut dyn FnMut(String)) {
    let disp = disposition(pw);
    let early = matches!(disp, Disposition::Intrinsic | Disposition::System | Disposition::Dynamic);

    if c.service.as_deref() == Some("systemd-user") {
        c.kind = Some("unspecified".into());
        if nonempty(&c.class).is_none() {
            c.class = Some(if early { "manager-early" } else { "manager" }.into());
        }
        c.tty = None;
    } else if c.tty.as_deref().is_some_and(|t| t.contains(':')) {
        // A tty with a colon is an X display put there for utmp.
        if nonempty(&c.display).is_none() {
            c.display = c.tty.take();
        }
        c.tty = None;
    } else if c.tty.as_deref() == Some("cron") {
        c.kind = Some("unspecified".into());
        if nonempty(&c.class).is_none() {
            c.class = Some("background".into());
        }
        c.tty = None;
    } else if c.tty.as_deref() == Some("ssh") {
        c.kind = Some("tty".into());
        if nonempty(&c.class).is_none() {
            c.class = Some("user".into());
        }
        c.tty = None;
    } else if let Some(t) = &c.tty {
        c.tty = Some(skip_dev_prefix(t).to_owned());
    }

    if let Some(display) = nonempty(&c.display).map(str::to_owned) {
        if c.vtnr == 0 {
            if nonempty(&c.seat).is_none() {
                if let Some(v) = seat_of_display(&display) {
                    c.seat = Some("seat0".into());
                    c.vtnr = v;
                }
            } else if c.seat.as_deref() == Some("seat0") {
                if let Some(v) = seat_of_display(&display) {
                    c.vtnr = v;
                }
            }
        }
    }

    if let Some(seat) = &c.seat {
        if seat != "seat0" && c.vtnr != 0 {
            debug(format!("Ignoring vtnr {} for {} which is not seat0.", c.vtnr, seat));
            c.vtnr = 0;
        }
    }

    if nonempty(&c.kind).is_none() {
        let k = if nonempty(&c.display).is_some() {
            "x11"
        } else if nonempty(&c.tty).is_some() {
            "tty"
        } else {
            "unspecified"
        };
        c.kind = Some(k.into());
        debug(format!("Automatically chose session type '{k}'."));
    }
    let kind = c.kind.clone().unwrap_or_default();

    if nonempty(&c.class).is_none() {
        let mut class = if kind == "unspecified" { "background" } else { "user" };
        if early {
            if class == "user" {
                class = if is_root(pw) {
                    "user-early"
                } else if matches!(kind.as_str(), "x11" | "wayland" | "mir") {
                    "user"
                } else {
                    "user-light"
                };
            } else {
                class = "background-light";
            }
        }
        c.class = Some(class.into());
        debug(format!("Automatically chose session class '{class}'."));
    }

    if c.incomplete && c.class.as_deref() == Some("user") {
        c.class = Some("user-incomplete".into());
    }

    c.remote = nonempty(&c.remote_host).is_some_and(|h| !is_localhost(h));
}

/// What logind answered to `CreateSession`.
struct Created {
    id: String,
    runtime_path: String,
    uid: u32,
    seat: Option<String>,
    vtnr: u32,
}

impl Systemd {
    fn parse_args(cx: &Ctx<'_>, args: &[String], last_cap: u32) -> Args {
        let mut a = Args::default();
        let all_caps = if last_cap >= 63 { u64::MAX } else { (1u64 << (last_cap + 1)) - 1 };
        let parse_caps = |value: &str, caps: &mut Option<u64>| {
            let (subtract, value) = match value.strip_prefix('~') {
                Some(rest) => (true, rest),
                None => (false, value),
            };
            if value.is_empty() {
                return;
            }
            for word in value.split(',') {
                let Some(c) = capability_from_name(word) else {
                    cx.log(Prio::Warning, &format!("Unknown capability, ignoring: {word}"));
                    continue;
                };
                let m = 1u64 << c;
                let b = caps.unwrap_or(if subtract { all_caps } else { 0 });
                *caps = Some(if subtract { b & !m } else { b | m });
            }
        };
        for arg in args {
            if let Some(p) = arg.strip_prefix("class=") {
                a.class = Some(p.to_owned());
            } else if let Some(p) = arg.strip_prefix("type=") {
                a.kind = Some(p.to_owned());
            } else if let Some(p) = arg.strip_prefix("desktop=") {
                a.desktop = Some(p.to_owned());
            } else if let Some(p) = arg.strip_prefix("area=") {
                a.area = Some(p.to_owned());
            } else if let Some(p) = arg.strip_prefix("inhibit=") {
                a.inhibit = Some(p.to_owned());
            } else if arg.strip_prefix("inhibit-why=").is_some() {
                // Only meaningful together with inhibit=.
            } else if arg == "debug" {
                a.debug = true;
            } else if let Some(p) = arg.strip_prefix("debug=") {
                match parse_boolean(p) {
                    Some(v) => a.debug = v,
                    None => cx.log(Prio::Warning, &format!("Failed to parse debug= argument, ignoring: {p}")),
                }
            } else if let Some(p) = arg.strip_prefix("default-capability-bounding-set=") {
                parse_caps(p, &mut a.bounding);
            } else if let Some(p) = arg.strip_prefix("default-capability-ambient-set=") {
                parse_caps(p, &mut a.ambient);
            } else {
                cx.log(Prio::Warning, &format!("Unknown parameter '{arg}', ignoring."));
            }
        }
        a
    }

    /// The environment the peer was started with, unless the peer runs
    /// with someone else's privileges (`secure_getenv` returns nothing in
    /// a setuid program, and its environment belongs to the invoker).
    fn peer_environ(cx: &Ctx<'_>) -> Vec<(String, String)> {
        let peer = *cx.peer();
        if peer.ruid != peer.euid || peer.rgid != peer.egid {
            return Vec::new();
        }
        let path = cx.host().paths.proc.join(peer.pid.to_string()).join("environ");
        let Ok(raw) = std::fs::read(path) else { return Vec::new() };
        raw.split(|b| *b == 0)
            .filter_map(|kv| {
                let kv = std::str::from_utf8(kv).ok()?;
                let (k, v) = kv.split_once('=')?;
                Some((k.to_owned(), v.to_owned()))
            })
            .collect()
    }

    /// `getenv_harder`: the PAM environment, then the caller's own.
    fn getenv_harder(cx: &Ctx<'_>, environ: &[(String, String)], key: &str, fallback: Option<&str>) -> Option<String> {
        if let Some(v) = cx.getenv(key).and_then(|v| std::str::from_utf8(v).ok()).filter(|v| !v.is_empty()) {
            return Some(v.to_owned());
        }
        if let Some((_, v)) = environ.iter().find(|(k, v)| k == key && !v.is_empty()) {
            return Some(v.clone());
        }
        fallback.map(str::to_owned)
    }

    /// `update_environment`: set, or remove when there is no value.
    fn update_environment(cx: &mut Ctx<'_>, key: &str, value: Option<&str>) -> Result<(), PamCode> {
        match value.filter(|v| !v.is_empty()) {
            None => {
                if cx.getenv(key).is_some() {
                    let r = cx.putenv(key);
                    if !matches!(r, PamCode::Success | PamCode::BadItem) {
                        cx.log(Prio::Warning, &format!("Failed to unset {key} environment variable"));
                        return Err(r);
                    }
                }
                Ok(())
            }
            Some(v) => match cx.putenv(&format!("{key}={v}")) {
                PamCode::Success => Ok(()),
                r => {
                    cx.log(Prio::Err, &format!("Failed to set environment variable {key}"));
                    Err(r)
                }
            },
        }
    }

    /// `get_seat_from_display`: find the X server behind a local display,
    /// and the virtual terminal it runs on.
    fn seat_from_display(cx: &Ctx<'_>, display: &str) -> Option<u32> {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixStream};

        if !display_is_local(display) {
            return None;
        }
        let digits: String = display.chars().skip(1).take_while(char::is_ascii_digit).collect();
        let paths = &cx.host().paths;
        let file = paths.x11_sockets.join(format!("X{digits}"));
        let abstract_name = file.to_string_lossy().into_owned();
        let stream = SocketAddr::from_abstract_name(abstract_name.as_bytes())
            .and_then(|addr| UnixStream::connect_addr(&addr))
            .or_else(|_| UnixStream::connect(&file))
            .ok()?;
        let server = rustix::net::sockopt::socket_peercred(&stream).ok()?.pid.as_raw_nonzero().get();

        // Field 7 of /proc/<pid>/stat, after the parenthesised command.
        let stat = std::fs::read_to_string(paths.proc.join(server.to_string()).join("stat")).ok()?;
        let after = stat.rsplit_once(')')?.1;
        let tty_nr: u64 = after.split_whitespace().nth(4)?.parse().ok()?;
        if tty_nr == 0 {
            return None;
        }
        let major = (tty_nr >> 8) & 0xfff;
        let minor = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00);
        let link = std::fs::read_link(paths.sys.join(format!("dev/char/{major}:{minor}"))).ok()?;
        vtnr_from_tty(link.file_name()?.to_str()?)
    }

    /// The `PID` parameter: the peer, with its pidfd inode number and the
    /// boot id when known, so that logind can tell that the process it
    /// finds under this number is the one the engine was talking to.
    fn pid_parameter(cx: &Ctx<'_>) -> Value {
        let peer = cx.peer();
        let pid = Value::uint(peer.pid.max(0) as u64);
        let Some(id) = peer.pidfd_id else { return pid };
        let boot = std::fs::read_to_string(cx.host().paths.proc.join("sys/kernel/random/boot_id"))
            .map(|s| s.trim().replace('-', ""))
            .ok()
            .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()));
        match boot {
            Some(boot) => Value::object([("pid", pid), ("pidfdId", Value::uint(id)), ("bootId", Value::String(boot))]),
            None => pid,
        }
    }

    /// `register_session`. `Ok(None)`: nothing was registered, and that is
    /// fine.
    fn register(cx: &mut Ctx<'_>, c: &Session, pw: &Passwd, debug: bool) -> Result<Option<Created>, PamCode> {
        let class = c.class.clone().unwrap_or_default();
        let kind = c.kind.clone().unwrap_or_default();
        if class == "none" {
            if debug {
                cx.log(Prio::Debug, "Skipping logind registration for session class none.");
            }
            return Ok(None);
        }
        let paths = cx.host().paths.clone();
        if !paths.logind_seats.exists() {
            if debug {
                cx.log(Prio::Debug, "Skipping logind registration as logind is not running.");
            }
            return Ok(None);
        }

        if debug {
            cx.log(
                Prio::Debug,
                &format!(
                    "Asking logind to create session: uid={} pid={} service={} type={} class={} desktop={} seat={} vtnr={} tty={} display={} remote={} remote_user={} remote_host={}",
                    pw.uid,
                    cx.peer().pid,
                    c.service.as_deref().unwrap_or(""),
                    kind,
                    class,
                    c.desktop.as_deref().unwrap_or(""),
                    c.seat.as_deref().unwrap_or(""),
                    c.vtnr,
                    c.tty.as_deref().unwrap_or(""),
                    c.display.as_deref().unwrap_or(""),
                    if c.remote { "yes" } else { "no" },
                    c.remote_user.as_deref().unwrap_or(""),
                    c.remote_host.as_deref().unwrap_or(""),
                ),
            );
        }

        let mut params: Vec<(&'static str, Value)> = vec![
            ("UID", Value::uint(u64::from(pw.uid))),
            ("PID", Self::pid_parameter(cx)),
            // Enumeration values are written with underscores on the wire.
            ("Type", Value::String(kind.replace('-', "_"))),
            ("Class", Value::String(class.replace('-', "_"))),
            ("Remote", Value::Bool(c.remote)),
        ];
        let mut opt = |name: &'static str, v: &Option<String>| {
            if let Some(v) = nonempty(v) {
                params.push((name, Value::str(v)));
            }
        };
        opt("Service", &c.service);
        opt("Desktop", &c.desktop);
        opt("Seat", &c.seat);
        opt("TTY", &c.tty);
        opt("Display", &c.display);
        opt("RemoteUser", &c.remote_user);
        opt("RemoteHost", &c.remote_host);
        if c.vtnr != 0 {
            params.push(("VTNr", Value::uint(u64::from(c.vtnr))));
        }
        if !c.extra_device_access.is_empty() {
            params.push(("ExtraDeviceAccess", Value::Array(c.extra_device_access.iter().map(|s| Value::str(s)).collect())));
        }

        let reply = match varlink::call(&paths.logind_varlink, "io.systemd.Login.CreateSession", Value::object(params), TIMEOUT) {
            Ok(r) => r,
            Err(varlink::Error::Connect(e)) => {
                // The C module falls back to D-Bus here; this port does not
                // speak D-Bus.
                cx.log(
                    Prio::Err,
                    &format!("Failed to connect to logind via Varlink ({e}); registration over D-Bus is not supported (needs systemd 258 or later)"),
                );
                return Err(PamCode::SessionErr);
            }
            Err(e) => {
                cx.log(Prio::Err, &format!("Failed to issue io.systemd.Login.CreateSession varlink call: {e}"));
                return Err(PamCode::ServiceErr);
            }
        };
        match reply.error.as_deref() {
            Some("io.systemd.Login.AlreadySessionMember") => {
                // Already in a session: nothing to do.
                if debug {
                    cx.log(Prio::Debug, "Not creating session: io.systemd.Login.AlreadySessionMember");
                }
                return Ok(None);
            }
            Some(err) => {
                cx.log(Prio::Err, &format!("Varlink call io.systemd.Login.CreateSession failed: {err}"));
                return Err(PamCode::ServiceErr);
            }
            None => {}
        }

        let p = &reply.parameters;
        let parsed = (|| {
            let id = p.get("Id")?.as_str()?.to_owned();
            let runtime_path = p.get("RuntimePath")?.as_str()?.to_owned();
            let uid = u32::try_from(p.get("UID")?.as_u64()?).ok()?;
            let seat = match p.get("Seat") {
                None | Some(Value::Null) => None,
                Some(v) => Some(v.as_str()?.to_owned()),
            };
            let vtnr = match p.get("VTNr") {
                None | Some(Value::Null) => 0,
                Some(v) => u32::try_from(v.as_u64()?).ok()?,
            };
            Some(Created { id, runtime_path, uid, seat, vtnr })
        })();
        let Some(created) = parsed else {
            cx.log(Prio::Err, "Failed to parse CreateSession() reply");
            return Err(PamCode::ServiceErr);
        };
        if debug {
            cx.log(
                Prio::Debug,
                &format!(
                    "Reply from logind: id={} runtime_path={} seat={} vtnr={} original_uid={}",
                    created.id,
                    created.runtime_path,
                    created.seat.as_deref().unwrap_or(""),
                    created.vtnr,
                    created.uid
                ),
            );
        }
        Ok(Some(created))
    }

    /// `validate_runtime_directory`.
    fn runtime_directory_ok(cx: &Ctx<'_>, path: &str, uid: u32) -> bool {
        let problem = if !path.starts_with('/') {
            Some(format!("Provided runtime directory '{path}' is not absolute."))
        } else {
            match std::fs::symlink_metadata(path) {
                Err(e) => Some(format!("Failed to stat() runtime directory '{path}': {}", crate::log::strerror(&e))),
                Ok(m) if !m.is_dir() => Some(format!("Runtime directory '{path}' is not actually a directory.")),
                Ok(m) if m.uid() != uid => {
                    Some(format!("Runtime directory '{path}' is not owned by UID {uid}, as it should."))
                }
                Ok(_) => None,
            }
        };
        match problem {
            None => true,
            Some(p) => {
                cx.log(Prio::Err, &p);
                cx.log(Prio::Warning, "Not setting $XDG_RUNTIME_DIR, as the directory is not in order.");
                false
            }
        }
    }

    /// `import_shell_credentials`: service credentials of the caller that
    /// become environment variables of the session.
    fn import_shell_credentials(cx: &mut Ctx<'_>, environ: &[(String, String)], debug: bool) -> Result<(), PamCode> {
        const PROPAGATE: [(&str, &str); 3] = [
            ("shell.prompt.prefix", "SHELL_PROMPT_PREFIX"),
            ("shell.prompt.suffix", "SHELL_PROMPT_SUFFIX"),
            ("shell.welcome", "SHELL_WELCOME"),
        ];
        let dir = environ
            .iter()
            .find(|(k, _)| k == "CREDENTIALS_DIRECTORY")
            .map(|(_, v)| v.as_str())
            .filter(|d| d.starts_with('/') && !Path::new(d).components().any(|c| c.as_os_str() == ".."));
        for (credential, var) in PROPAGATE {
            let value = dir
                .and_then(|d| std::fs::read(Path::new(d).join(credential)).ok())
                .filter(|v| v.len() <= 1 << 20)
                .and_then(|mut v| {
                    if let Some(nul) = v.iter().position(|b| *b == 0) {
                        v.truncate(nul);
                    }
                    String::from_utf8(v).ok()
                });
            let Some(value) = value else {
                if debug {
                    cx.log(Prio::Debug, &format!("Failed to read credential '{credential}', ignoring"));
                }
                continue;
            };
            match cx.putenv(&format!("{var}={value}")) {
                PamCode::Success => {}
                r => {
                    cx.log(Prio::Err, &format!("Failed to set environment variable {var}"));
                    return Err(r);
                }
            }
        }
        Ok(())
    }

    fn open(&self, cx: &mut Ctx<'_>, args: &[String]) -> Result<(), PamCode> {
        let paths = cx.host().paths.clone();
        let last_cap = std::fs::read_to_string(paths.proc.join("sys/kernel/cap_last_cap"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(40);
        let a = Self::parse_args(cx, args, last_cap);
        let debug = a.debug;
        if debug {
            cx.log(Prio::Debug, "pam-systemd: initializing...");
        }

        // acquire_user_record
        let username = cx.get_user(None).inspect_err(|_| cx.log(Prio::Err, "Failed to get user name"))?;
        if username.is_empty() {
            cx.log(Prio::Err, "User name not valid.");
            return Err(PamCode::ServiceErr);
        }
        let Some(pw) = userdb::getpwnam(&paths, &username) else {
            cx.log(Prio::Err, "Failed to get user record");
            return Err(PamCode::UserUnknown);
        };

        let environ = Self::peer_environ(cx);
        let harder = |cx: &Ctx<'_>, key: &str, fallback: Option<&str>| Self::getenv_harder(cx, &environ, key, fallback);

        let mut c = Session {
            service: cx.item(Item::Service).map(str::to_owned),
            display: cx.item(Item::Xdisplay).map(str::to_owned),
            tty: cx.item(Item::Tty).map(str::to_owned),
            remote_user: cx.item(Item::Ruser).map(str::to_owned),
            remote_host: cx.item(Item::Rhost).map(str::to_owned),
            seat: harder(cx, "XDG_SEAT", None),
            kind: harder(cx, "XDG_SESSION_TYPE", a.kind.as_deref()),
            class: harder(cx, "XDG_SESSION_CLASS", a.class.as_deref()),
            desktop: harder(cx, "XDG_SESSION_DESKTOP", a.desktop.as_deref()),
            ..Session::default()
        };
        if let Some(v) = harder(cx, "XDG_VTNR", None) {
            match v.parse::<u32>() {
                Ok(n) => c.vtnr = n,
                Err(_) => cx.log(
                    Prio::Warning,
                    &format!("Failed to parse environment variable value '{v}' of 'XDG_VTNR' as unsigned integer, falling back to using 0."),
                ),
            }
        }
        if let Some(v) = harder(cx, "XDG_SESSION_INCOMPLETE", None) {
            match parse_boolean(&v) {
                Some(b) => c.incomplete = b,
                None => cx.log(
                    Prio::Warning,
                    &format!("Failed to parse environment variable value '{v}' of 'XDG_SESSION_INCOMPLETE', falling back to using 'false'."),
                ),
            }
        }
        if let Some(v) = harder(cx, "XDG_SESSION_EXTRA_DEVICE_ACCESS", None) {
            c.extra_device_access = v.split(':').filter(|s| !s.is_empty()).map(str::to_owned).collect();
        }
        if harder(cx, "XDG_AREA", a.area.as_deref()).is_some_and(|v| !v.is_empty()) {
            cx.log(Prio::Warning, "User areas are not supported by this port of pam_systemd, ignoring area request.");
        }
        if harder(cx, "XDG_SESSION_INHIBIT", a.inhibit.as_deref()).is_some() {
            cx.log(Prio::Warning, "Inhibitor locks are not supported by this port of pam_systemd, ignoring.");
        }

        let mut notes = Vec::new();
        mangle(&mut c, &pw, &mut |display| Self::seat_from_display(cx, display), &mut |m| notes.push(m));
        if debug {
            for n in &notes {
                cx.log(Prio::Debug, n);
            }
        }
        if c.incomplete && c.class.as_deref() != Some("user-incomplete") {
            cx.log(
                Prio::Warning,
                &format!(
                    "PAM session of class '{}' is incomplete, which is not supported, ignoring.",
                    c.class.as_deref().unwrap_or("")
                ),
            );
        }

        let created = Self::register(cx, &c, &pw, debug)?;

        let mut runtime_dir = None;
        if let Some(s) = &created {
            Self::update_environment(cx, "XDG_SESSION_ID", Some(&s.id))?;
            Self::update_environment(cx, "XDG_SESSION_TYPE", c.kind.as_deref())?;
            Self::update_environment(cx, "XDG_SESSION_CLASS", c.class.as_deref())?;
            Self::update_environment(cx, "XDG_SESSION_DESKTOP", c.desktop.as_deref())?;
            let extra = c.extra_device_access.join(":");
            Self::update_environment(cx, "XDG_SESSION_EXTRA_DEVICE_ACCESS", Some(&extra))?;
            Self::update_environment(cx, "XDG_SEAT", s.seat.as_deref())?;
            if s.vtnr > 0 {
                Self::update_environment(cx, "XDG_VTNR", Some(&s.vtnr.to_string()))?;
            }
            // Not for a session that belongs to another user (su, sudo):
            // the directory would be the wrong one.
            if s.uid == pw.uid && Self::runtime_directory_ok(cx, &s.runtime_path, pw.uid) {
                runtime_dir = Some(s.runtime_path.clone());
            }
        }
        let seat = created.as_ref().and_then(|s| s.seat.clone());

        Self::import_shell_credentials(cx, &environ, debug)?;

        // setup_environment, without areas.
        let home = if !pw.dir.is_empty() {
            pw.dir.as_str()
        } else if is_root(&pw) {
            "/root"
        } else {
            "/"
        };
        Self::update_environment(cx, "XDG_AREA", None)?;
        Self::update_environment(cx, "HOME", Some(home))?;
        if let Some(rt) = &runtime_dir {
            Self::update_environment(cx, "XDG_RUNTIME_DIR", Some(rt))?;
            // export_legacy_dbus_address
            if Path::new(rt).join("bus").exists() {
                Self::update_environment(cx, "DBUS_SESSION_BUS_ADDRESS", Some(&format!("unix:path={rt}/bus")))?;
            }
        }

        // apply_user_record_settings: an /etc/passwd account has no umask,
        // nice level, limits, environment or capability sets of its own,
        // which leaves the default ambient set.
        if a.bounding.is_some() {
            cx.log(
                Prio::Warning,
                "default-capability-bounding-set= is not supported by this port of pam_systemd, ignoring.",
            );
        }
        let default_ambient = (disposition(&pw) == Disposition::Regular
            && (c.service.as_deref() == Some("systemd-user") || nonempty(&seat).is_some()))
        .then_some(1u64 << CAP_WAKE_ALARM);
        if let Some(mask) = a.ambient.or(default_ambient).filter(|m| *m != 0) {
            if cx.apply(Effect::SetAmbientCaps { mask }).is_err() {
                cx.log(Prio::Err, "Failed to set ambient capabilities, ignoring");
            }
        }
        Ok(())
    }

    fn close(&self, cx: &mut Ctx<'_>, args: &[String]) -> Result<(), PamCode> {
        let debug = args.iter().any(|a| a == "debug" || a.strip_prefix("debug=").and_then(parse_boolean) == Some(true));
        if debug {
            cx.log(Prio::Debug, "pam-systemd: shutting down...");
        }
        let Some(id) = cx.getenv("XDG_SESSION_ID").and_then(|v| std::str::from_utf8(v).ok()).map(str::to_owned) else {
            return Ok(());
        };
        // logind takes this only from a process inside the session, so
        // the application says it itself (see `Effect::ReleaseLogindSession`).
        const ENOENT: u32 = 2;
        match cx.apply(Effect::ReleaseLogindSession { id: id.into_bytes() }) {
            Ok(()) => Ok(()),
            Err(ENOENT) => {
                cx.log(Prio::Err, "Failed to release session: cannot reach logind via Varlink");
                Err(PamCode::SessionErr)
            }
            Err(errno) => {
                cx.log(Prio::Err, &format!("Varlink call io.systemd.Login.ReleaseSession failed (errno {errno})"));
                Err(PamCode::ServiceErr)
            }
        }
    }
}

impl Module for Systemd {
    fn open_session(&self, cx: &mut Ctx<'_>, _flags: u32, args: &[String]) -> PamCode {
        match self.open(cx, args) {
            Ok(()) => PamCode::Success,
            Err(code) => code,
        }
    }

    fn close_session(&self, cx: &mut Ctx<'_>, _flags: u32, args: &[String]) -> PamCode {
        match self.close(cx, args) {
            Ok(()) => PamCode::Success,
            Err(code) => code,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(name: &str, uid: u32) -> Passwd {
        Passwd {
            name: name.into(),
            passwd: "x".into(),
            uid,
            gid: uid,
            gecos: String::new(),
            dir: format!("/home/{name}"),
            shell: "/bin/sh".into(),
        }
    }

    fn run(mut c: Session, user: &Passwd) -> Session {
        mangle(&mut c, user, &mut |_| None, &mut |_| {});
        c
    }

    fn s(v: &str) -> Option<String> {
        Some(v.to_owned())
    }

    #[test]
    fn console_login() {
        let c = run(Session { service: s("login"), tty: s("/dev/tty1"), ..Session::default() }, &pw("alice", 1000));
        assert_eq!((c.kind.as_deref(), c.class.as_deref(), c.tty.as_deref()), (Some("tty"), Some("user"), Some("tty1")));
        assert!(!c.remote);
        // Root gets an early session, so that it can log in before
        // systemd-user-sessions has run.
        let c = run(Session { service: s("login"), tty: s("tty1"), ..Session::default() }, &pw("root", 0));
        assert_eq!(c.class.as_deref(), Some("user-early"));
        // System users get no service manager unless the session is
        // graphical.
        let c = run(Session { service: s("login"), tty: s("tty1"), ..Session::default() }, &pw("svc", 400));
        assert_eq!(c.class.as_deref(), Some("user-light"));
        let c = run(Session { service: s("gdm"), display: s(":0"), ..Session::default() }, &pw("svc", 400));
        assert_eq!((c.kind.as_deref(), c.class.as_deref()), (Some("x11"), Some("user")));
    }

    #[test]
    fn ssh_cron_and_the_user_manager() {
        let c = run(
            Session { service: s("sshd"), tty: s("ssh"), remote_host: s("192.0.2.7"), ..Session::default() },
            &pw("alice", 1000),
        );
        assert_eq!((c.kind.as_deref(), c.class.as_deref(), c.tty.as_deref()), (Some("tty"), Some("user"), None));
        assert!(c.remote);
        let c = run(Session { service: s("crond"), tty: s("cron"), ..Session::default() }, &pw("alice", 1000));
        assert_eq!((c.kind.as_deref(), c.class.as_deref(), c.tty.as_deref()), (Some("unspecified"), Some("background"), None));
        let c = run(Session { service: s("systemd-user"), tty: s("tty3"), ..Session::default() }, &pw("alice", 1000));
        assert_eq!((c.kind.as_deref(), c.class.as_deref(), c.tty.as_deref()), (Some("unspecified"), Some("manager"), None));
        let c = run(Session { service: s("systemd-user"), ..Session::default() }, &pw("root", 0));
        assert_eq!(c.class.as_deref(), Some("manager-early"));
        // No tty, no display: a background session; light for a system user.
        let c = run(Session { service: s("atd"), ..Session::default() }, &pw("alice", 1000));
        assert_eq!((c.kind.as_deref(), c.class.as_deref()), (Some("unspecified"), Some("background")));
        let c = run(Session { service: s("atd"), ..Session::default() }, &pw("svc", 400));
        assert_eq!(c.class.as_deref(), Some("background-light"));
    }

    #[test]
    fn displays_seats_and_overrides() {
        // An X display in the tty item moves to the display.
        let c = run(Session { service: s("xdm"), tty: s(":0"), ..Session::default() }, &pw("alice", 1000));
        assert_eq!((c.display.as_deref(), c.tty.as_deref(), c.kind.as_deref()), (Some(":0"), None, Some("x11")));
        // The display's terminal is looked up only without a known one.
        let mut c = Session { service: s("xdm"), display: s(":0"), ..Session::default() };
        mangle(&mut c, &pw("alice", 1000), &mut |_| Some(7), &mut |_| {});
        assert_eq!((c.seat.as_deref(), c.vtnr), (Some("seat0"), 7));
        let mut c = Session { service: s("xdm"), display: s(":0"), seat: s("seat1"), ..Session::default() };
        mangle(&mut c, &pw("alice", 1000), &mut |_| Some(7), &mut |_| {});
        assert_eq!((c.seat.as_deref(), c.vtnr), (Some("seat1"), 0));
        // A terminal number makes no sense on another seat.
        let c = run(Session { seat: s("seat1"), vtnr: 3, tty: s("tty3"), ..Session::default() }, &pw("alice", 1000));
        assert_eq!(c.vtnr, 0);
        // An explicit class is kept, and only "user" can be incomplete.
        let c = run(Session { tty: s("tty1"), class: s("greeter"), incomplete: true, ..Session::default() }, &pw("gdm", 120));
        assert_eq!(c.class.as_deref(), Some("greeter"));
        let c = run(Session { tty: s("tty1"), incomplete: true, ..Session::default() }, &pw("alice", 1000));
        assert_eq!(c.class.as_deref(), Some("user-incomplete"));
        let c = run(Session { tty: s("tty1"), remote_host: s("box.LOCALHOST"), ..Session::default() }, &pw("alice", 1000));
        assert!(!c.remote);
    }

    #[test]
    fn small_parsers() {
        assert_eq!(vtnr_from_tty("/dev/tty12"), Some(12));
        assert_eq!(vtnr_from_tty("tty0"), None);
        assert_eq!(vtnr_from_tty("tty64"), None);
        assert_eq!(vtnr_from_tty("ttyS0"), None);
        assert_eq!(vtnr_from_tty("pts/3"), None);
        assert_eq!(capability_from_name("CAP_WAKE_ALARM"), Some(35));
        assert_eq!(capability_from_name("cap_chown"), Some(0));
        assert_eq!(capability_from_name("12"), Some(12));
        assert_eq!(capability_from_name("cap_nope"), None);
        assert_eq!(parse_boolean("Yes"), Some(true));
        assert_eq!(parse_boolean("off"), Some(false));
        assert_eq!(parse_boolean("maybe"), None);
        assert!(display_is_local(":0.0"));
        assert!(!display_is_local("host:0"));
        assert_eq!(disposition(&pw("nobody", 65534)), Disposition::Intrinsic);
        assert_eq!(disposition(&pw("dyn", 61184)), Disposition::Dynamic);
        assert_eq!(disposition(&pw("alice", 1000)), Disposition::Regular);
    }
}
