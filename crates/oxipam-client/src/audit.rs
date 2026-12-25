//! Audit records, as libpam writes them when it is built with libaudit
//! (`libpam/pam_audit.c`, libaudit's `audit_log_acct_message`).
//!
//! After every stack function libpam tells the kernel's audit system what
//! happened: `op=PAM:authentication grantors=pam_unix acct="alice"
//! exe="/usr/bin/sshd" hostname=::1 addr=::1 terminal=ssh res=success`.
//! The kernel adds who said it (process, user, audit login id, session),
//! so the record has to come from the application, not from the daemon.
//! The daemon supplies the one thing only it knows, the grantors: the
//! modules whose success the result rests on.
//!
//! No `unsafe` here: the netlink socket is rustix's.

use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use oxipam_proto::consts::{PAM_DELETE_CRED, PAM_ESTABLISH_CRED, PAM_REFRESH_CRED, PAM_REINITIALIZE_CRED};
use oxipam_proto::{Op, PamCode};
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

/// Audit record types (`linux/audit.h`).
pub const AUDIT_USER_AUTH: u16 = 1100;
pub const AUDIT_USER_ACCT: u16 = 1101;
pub const AUDIT_CRED_ACQ: u16 = 1103;
pub const AUDIT_CRED_DISP: u16 = 1104;
pub const AUDIT_USER_START: u16 = 1105;
pub const AUDIT_USER_END: u16 = 1106;
pub const AUDIT_USER_CHAUTHTOK: u16 = 1108;
pub const AUDIT_USER_ERR: u16 = 1109;
pub const AUDIT_CRED_REFR: u16 = 1110;

/// What happened, for the record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// One of the six stack functions returned.
    Call { op: Op, flags: u32 },
    /// `pam_end` on a handle that never ran an audited stack: libpam
    /// assumes sshd going through the motions for a user that does not
    /// exist.
    BadIdent,
}

impl Event {
    /// The record type and libpam's name for the operation.
    pub fn kind(self) -> (u16, &'static str) {
        match self {
            Event::Call { op: Op::Authenticate, .. } => (AUDIT_USER_AUTH, "authentication"),
            Event::Call { op: Op::OpenSession, .. } => (AUDIT_USER_START, "session_open"),
            Event::Call { op: Op::CloseSession, .. } => (AUDIT_USER_END, "session_close"),
            Event::Call { op: Op::AcctMgmt, .. } => (AUDIT_USER_ACCT, "accounting"),
            Event::Call { op: Op::Chauthtok, .. } => (AUDIT_USER_CHAUTHTOK, "chauthtok"),
            Event::Call { op: Op::Setcred, flags } => {
                let ty = if flags & PAM_ESTABLISH_CRED != 0 {
                    AUDIT_CRED_ACQ
                } else if flags & (PAM_REINITIALIZE_CRED | PAM_REFRESH_CRED) != 0 {
                    AUDIT_CRED_REFR
                } else if flags & PAM_DELETE_CRED != 0 {
                    AUDIT_CRED_DISP
                } else {
                    AUDIT_USER_ERR
                };
                (ty, "setcred")
            }
            Event::BadIdent => (AUDIT_USER_ERR, "bad_ident"),
        }
    }
}

/// What the record says besides the event.
#[derive(Clone, Copy, Default, Debug)]
pub struct Subject<'a> {
    /// `PAM_USER`.
    pub user: Option<&'a [u8]>,
    /// `PAM_RHOST`.
    pub rhost: Option<&'a [u8]>,
    /// `PAM_TTY`.
    pub tty: Option<&'a [u8]>,
}

/// libaudit's `audit_value_needs_encoding`: a value with a quote, a space,
/// a control character or anything beyond ASCII is written as hex.
fn needs_encoding(v: &[u8]) -> bool {
    v.iter().any(|&b| b == b'"' || !(0x21..=0x7e).contains(&b))
}

/// A value as libaudit writes it: `"text"`, or bare upper-case hex.
fn value(v: &[u8]) -> String {
    if needs_encoding(v) {
        v.iter().map(|b| format!("{b:02X}")).collect()
    } else {
        format!("\"{}\"", String::from_utf8_lossy(v))
    }
}

/// `_resolve_addr`, without the name service: the address a numeric host
/// stands for, else `?`. A library inside sshd should not start DNS
/// lookups of its own, and sshd hands over numeric addresses by default.
fn addr_of(host: Option<&[u8]>) -> String {
    host.and_then(|h| std::str::from_utf8(h).ok())
        .and_then(|h| h.parse::<std::net::IpAddr>().ok())
        .map_or_else(|| "?".to_owned(), |a| a.to_string())
}

/// What libaudit finds out about the process that writes the record.
#[derive(Clone, Default, Debug)]
pub struct Writer {
    /// The program's path.
    pub exe: Option<Vec<u8>>,
    /// The terminal on its standard descriptors, if any.
    pub tty: Option<Vec<u8>>,
    /// The name of this machine.
    pub host: Option<Vec<u8>>,
}

impl Writer {
    /// This process.
    pub fn this() -> Writer {
        Writer { exe: own_exe(), tty: own_tty(), host: own_host() }
    }
}

/// libaudit's `_get_hostname`: somebody at a terminal of this machine, as
/// far as the terminal's name tells, comes from this machine.
fn is_local_terminal(tty: &[u8]) -> bool {
    [&b"pts"[..], b"tty", b"/dev/tty", b"/dev/pts"].iter().any(|p| tty.starts_with(p))
}

/// The text of the record; depends on nothing but its arguments.
pub fn message(event: Event, code: i32, grantors: &[u8], subject: &Subject<'_>, writer: &Writer) -> String {
    let (_, name) = event.kind();
    let success = code == PamCode::Success.as_i32();
    // `_pam_list_grantors`: only a success has grantors.
    let grantors = if success && !grantors.is_empty() { String::from_utf8_lossy(grantors).into_owned() } else { "?".to_owned() };
    let subject = if event == Event::BadIdent { Subject { user: None, ..*subject } } else { *subject };
    text(&format!("PAM:{name} grantors={grantors}"), code, &subject, writer)
}

/// `_pam_audit_writelog` and `audit_log_acct_message`: the record for
/// operation `op` with result `code`.
fn text(op: &str, code: i32, subject: &Subject<'_>, writer: &Writer) -> String {
    let success = code == PamCode::Success.as_i32();
    // libpam: the user, unless there is none or the stack said it does
    // not know one. libaudit keeps 32 bytes of it.
    let acct: &[u8] = match subject.user {
        Some(u) if code != PamCode::UserUnknown.as_i32() => &u[..u.len().min(32)],
        _ => b"?",
    };
    let rhost = subject.rhost.filter(|h| !h.is_empty());
    let tty = match subject.tty {
        Some([]) => None,
        Some(t) => Some(t),
        None => writer.tty.as_deref(),
    };
    // The address is looked up before this machine's name is filled in.
    let host = rhost.or_else(|| tty.filter(|t| is_local_terminal(t)).and(writer.host.as_deref()));
    format!(
        "op={op} acct={} exe={} hostname={} addr={} terminal={} res={}",
        value(acct),
        writer.exe.as_deref().map_or_else(|| "\"?\"".to_owned(), value),
        host.map_or_else(|| "?".into(), String::from_utf8_lossy),
        addr_of(rhost),
        tty.map_or_else(|| "?".into(), String::from_utf8_lossy),
        if success { "success" } else { "failed" },
    )
}

/// `_get_tty`: the terminal on standard input, output or error, without
/// its `/dev/`.
fn own_tty() -> Option<Vec<u8>> {
    use std::io::IsTerminal;
    use std::os::unix::ffi::OsStrExt;
    let terminal = [std::io::stdin().is_terminal(), std::io::stdout().is_terminal(), std::io::stderr().is_terminal()];
    let fd = terminal.iter().position(|t| *t)?;
    let path = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    let bytes = path.as_os_str().as_bytes();
    Some(bytes.strip_prefix(b"/dev/").unwrap_or(bytes).to_vec())
}

fn own_exe() -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    std::fs::read_link(Path::new("/proc/self/exe")).ok().map(|p| p.as_os_str().as_bytes().to_vec())
}

fn own_host() -> Option<Vec<u8>> {
    Some(rustix::system::uname().nodename().to_bytes().to_vec())
}

/// How sending went.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sent {
    /// The kernel took the record, or has no audit system, or nobody may
    /// be told (an unprivileged program): in each case libpam goes on as
    /// if nothing had happened.
    Fine,
    /// The audit socket could not be opened (`audit_open() failed`).
    OpenFailed(i32),
    /// The kernel refused the record (`audit_log_acct_message() failed`).
    WriteFailed(i32),
}

const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLMSG_HDRLEN: usize = 16;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// The netlink message carrying `text` (with its NUL), as `audit_send`
/// builds it.
pub fn frame(ty: u16, seq: u32, text: &str) -> Vec<u8> {
    let size = text.len() + 1;
    let len = align4(NLMSG_HDRLEN) + align4(size);
    let mut buf = Vec::with_capacity(len);
    buf.extend_from_slice(&(len as u32).to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(text.as_bytes());
    buf.resize(len, 0);
    buf
}

/// The error code in a netlink acknowledgement: 0 for success, a negative
/// errno otherwise. `None`: not an acknowledgement.
pub fn ack_error(reply: &[u8]) -> Option<i32> {
    if reply.len() < NLMSG_HDRLEN + 4 || u16::from_ne_bytes([reply[4], reply[5]]) != NLMSG_ERROR {
        return None;
    }
    Some(i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]))
}

/// One attempt: send, wait for the kernel's verdict. `Ok(0)`: accepted.
fn send_once(fd: &rustix::fd::OwnedFd, ty: u16, text: &str) -> Result<i32, Errno> {
    let msg = frame(ty, 1, text);
    let kernel = SocketAddrNetlink::new(0, 0);
    loop {
        match rustix::net::sendto(fd, &msg, SendFlags::empty(), &kernel) {
            Ok(_) => break,
            Err(Errno::INTR) => {}
            Err(e) => return Err(e),
        }
    }
    let mut reply = [0u8; 256];
    loop {
        match rustix::net::recv(fd, &mut reply[..], RecvFlags::empty()) {
            Ok((n, _)) => return Ok(ack_error(&reply[..n]).unwrap_or(0)),
            Err(Errno::INTR) => {}
            // No verdict in time. libaudit waits forty seconds and then
            // reports this; a login should not hang that long on audit.
            Err(e) => return Err(e),
        }
    }
}

/// Send one record to the kernel: `audit_open`, `audit_log_acct_message`,
/// `audit_close`, with libpam's reading of the outcomes.
pub fn send(ty: u16, text: &str) -> Sent {
    let fd = match rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(rustix::net::netlink::AUDIT),
    ) {
        Ok(fd) => fd,
        // "You get these error codes only when the kernel doesn't have
        // audit compiled in."
        Err(Errno::INVAL | Errno::PROTONOSUPPORT | Errno::AFNOSUPPORT) => return Sent::Fine,
        Err(e) => return Sent::OpenFailed(e.raw_os_error()),
    };
    let _ = rustix::net::sockopt::set_socket_timeout(&fd, rustix::net::sockopt::Timeout::Recv, Some(Duration::from_secs(5)));
    let mut retried = false;
    loop {
        let errno = match send_once(&fd, ty, text) {
            Ok(0) => return Sent::Fine,
            Ok(e) => -e,
            Err(e) => e.raw_os_error(),
        };
        return match Errno::from_raw_os_error(errno) {
            // Nobody listening: a kernel built without audit.
            Errno::CONNREFUSED => Sent::Fine,
            // Not allowed to write audit records: an ordinary user's
            // program (a screen locker). Nothing to report.
            Errno::PERM => Sent::Fine,
            // libaudit: "if this is from loginuid immutable, a retry
            // would fix it".
            Errno::INVAL if !retried => {
                retried = true;
                continue;
            }
            _ => Sent::WriteFailed(errno),
        };
    }
}

/// Asks the kernel for the state of its audit system (`linux/audit.h`).
const AUDIT_GET: u16 = 1000;
/// Where `struct audit_status` keeps the process id of the registered
/// audit daemon: after `mask`, `enabled` and `failure`, 32 bits each.
const STATUS_PID: usize = 12;

/// The request for the audit status.
fn status_request(seq: u32) -> [u8; NLMSG_HDRLEN] {
    let mut buf = [0u8; NLMSG_HDRLEN];
    buf[0..4].copy_from_slice(&(NLMSG_HDRLEN as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&AUDIT_GET.to_ne_bytes());
    buf[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf
}

/// What one message from the kernel says about the audit daemon.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StatusReply {
    /// The status: the daemon's process id, 0 for none.
    Daemon(u32),
    /// The request was refused with this `errno`.
    Refused(i32),
    /// Something else (an acknowledgement, another kind of message): the
    /// answer is still to come.
    Other,
}

fn status_reply(reply: &[u8]) -> StatusReply {
    if let Some(error) = ack_error(reply) {
        return if error == 0 { StatusReply::Other } else { StatusReply::Refused(-error) };
    }
    let pid = NLMSG_HDRLEN + STATUS_PID;
    if reply.len() >= pid + 4 && u16::from_ne_bytes([reply[4], reply[5]]) == AUDIT_GET {
        return StatusReply::Daemon(u32::from_ne_bytes([reply[pid], reply[pid + 1], reply[pid + 2], reply[pid + 3]]));
    }
    StatusReply::Other
}

/// What the kernel lets this process know about an audit daemon.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Auditd {
    /// One is registered with the kernel.
    Registered,
    /// The kernel was asked and says none is.
    Missing,
    /// There is no audit system to ask. The kernel was built without one
    /// (no audit socket can be had), or this process is in a user
    /// namespace, which the kernel turns away with `ECONNREFUSED`.
    NoAudit,
    /// Asking failed with this `errno`: the process may not ask (the
    /// kernel tells only a process with `CAP_AUDIT_CONTROL`), or no answer
    /// came in time.
    Unknown(i32),
}

/// Ask the kernel whether an audit daemon is registered: what
/// `pam_loginuid`'s `require_auditd` wants to know.
pub fn auditd() -> Auditd {
    let fd = match rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(rustix::net::netlink::AUDIT),
    ) {
        Ok(fd) => fd,
        // As in `send`: only a kernel without audit says these.
        Err(Errno::INVAL | Errno::PROTONOSUPPORT | Errno::AFNOSUPPORT) => return Auditd::NoAudit,
        Err(e) => return Auditd::Unknown(e.raw_os_error()),
    };
    let _ = rustix::net::sockopt::set_socket_timeout(&fd, rustix::net::sockopt::Timeout::Recv, Some(Duration::from_secs(5)));
    let refused = |e: Errno| if e == Errno::CONNREFUSED { Auditd::NoAudit } else { Auditd::Unknown(e.raw_os_error()) };
    let kernel = SocketAddrNetlink::new(0, 0);
    let request = status_request(1);
    loop {
        match rustix::net::sendto(&fd, &request, SendFlags::empty(), &kernel) {
            Ok(_) => break,
            Err(Errno::INTR) => {}
            Err(e) => return refused(e),
        }
    }
    // The status is sent by a kernel thread of its own; whatever else
    // arrives first is skipped, up to a point.
    let mut reply = [0u8; 512];
    for _ in 0..8 {
        let n = loop {
            match rustix::net::recv(&fd, &mut reply[..], RecvFlags::empty()) {
                Ok((n, _)) => break n,
                Err(Errno::INTR) => {}
                Err(e) => return Auditd::Unknown(e.raw_os_error()),
            }
        };
        match status_reply(&reply[..n]) {
            StatusReply::Daemon(0) => return Auditd::Missing,
            StatusReply::Daemon(_) => return Auditd::Registered,
            StatusReply::Refused(errno) => return refused(Errno::from_raw_os_error(errno)),
            StatusReply::Other => {}
        }
    }
    Auditd::Unknown(Errno::PROTO.raw_os_error())
}

/// The result of [`Effect::RequireAuditd`](oxipam_proto::wire::Effect) in
/// this process.
pub fn require_auditd() -> u32 {
    use oxipam_proto::wire::{AUDITD_NO_AUDIT, AUDITD_NONE};
    const EIO: u32 = 5;
    match auditd() {
        Auditd::Registered => 0,
        Auditd::Missing => AUDITD_NONE,
        Auditd::NoAudit => AUDITD_NO_AUDIT,
        // Not to be mistaken for one of the answers above.
        Auditd::Unknown(errno) => match u32::try_from(errno) {
            Ok(0 | AUDITD_NO_AUDIT) | Err(_) => EIO,
            Ok(e) => e,
        },
    }
}

/// Write the record for `event`. Returns the code the application gets:
/// `code`, or `PAM_SYSTEM_ERR` when the record could not be written, as
/// libpam does (a system that must audit does not let logins through
/// unrecorded). `complain` receives the line libpam logs in that case.
pub fn record(
    event: Event,
    code: i32,
    grantors: &[u8],
    subject: &Subject<'_>,
    complain: &mut dyn FnMut(&str),
) -> i32 {
    let (ty, _) = event.kind();
    let text = message(event, code, grantors, subject, &Writer::this());
    if deliver(ty, &text, complain) { code } else { PamCode::SystemErr.as_i32() }
}

/// `pam_modutil_audit_write`: a record a module writes itself, of type
/// `ty`, about `what`. `true`: written, or nothing to write to.
pub fn module_record(ty: u16, what: &[u8], code: i32, subject: &Subject<'_>, complain: &mut dyn FnMut(&str)) -> bool {
    let op = format!("PAM:{}", String::from_utf8_lossy(what));
    deliver(ty, &text(&op, code, subject, &Writer::this()), complain)
}

/// Send, and say what libpam says when that fails. `false`: failed.
fn deliver(ty: u16, text: &str, complain: &mut dyn FnMut(&str)) -> bool {
    match send(ty, text) {
        Sent::Fine => true,
        Sent::OpenFailed(errno) => {
            complain(&format!("audit_open() failed: {}", std::io::Error::from_raw_os_error(errno).kind_text()));
            false
        }
        Sent::WriteFailed(errno) => {
            // Once per kind of failure, like libpam's static `old_errno`.
            static LAST: AtomicI32 = AtomicI32::new(-1);
            if LAST.swap(errno, Ordering::Relaxed) != errno {
                complain(&format!(
                    "audit_log_acct_message() failed: {}",
                    std::io::Error::from_raw_os_error(errno).kind_text()
                ));
            }
            false
        }
    }
}

/// `%m`: the system's words for an error, without Rust's "(os error N)".
trait KindText {
    fn kind_text(&self) -> String;
}

impl KindText for std::io::Error {
    fn kind_text(&self) -> String {
        let text = self.to_string();
        match text.rfind(" (os error ") {
            Some(at) => text[..at].to_owned(),
            None => text,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer on a machine called "box".
    fn w(exe: Option<&[u8]>, tty: Option<&[u8]>) -> Writer {
        Writer { exe: exe.map(<[u8]>::to_vec), tty: tty.map(<[u8]>::to_vec), host: Some(b"box".to_vec()) }
    }

    const AUTH: Event = Event::Call { op: Op::Authenticate, flags: 0 };

    #[test]
    fn the_record_reads_like_libaudit_s() {
        let subject = Subject { user: Some(b"alice"), rhost: Some(b"::1"), tty: Some(b"ssh") };
        assert_eq!(
            message(AUTH, 0, b"pam_unix", &subject, &w(Some(b"/usr/bin/sshd"), None)),
            "op=PAM:authentication grantors=pam_unix acct=\"alice\" exe=\"/usr/bin/sshd\" hostname=::1 addr=::1 terminal=ssh res=success"
        );
        // A failure has no grantors, whatever the engine sent.
        assert_eq!(
            message(AUTH, PamCode::AuthErr.as_i32(), b"pam_unix", &subject, &w(Some(b"/usr/bin/sshd"), None)),
            "op=PAM:authentication grantors=? acct=\"alice\" exe=\"/usr/bin/sshd\" hostname=::1 addr=::1 terminal=ssh res=failed"
        );
        // An unknown user is not named; a host name is not looked up.
        let subject = Subject { user: Some(b"mallory"), rhost: Some(b"gateway.example"), tty: None };
        assert_eq!(
            message(AUTH, PamCode::UserUnknown.as_i32(), b"", &subject, &w(None, Some(b"pts/3"))),
            "op=PAM:authentication grantors=? acct=\"?\" exe=\"?\" hostname=gateway.example addr=? terminal=pts/3 res=failed"
        );
        // Nothing known at all.
        assert_eq!(
            message(Event::BadIdent, PamCode::UserUnknown.as_i32(), b"", &Subject::default(), &w(Some(b"/bin/x"), None)),
            "op=PAM:bad_ident grantors=? acct=\"?\" exe=\"/bin/x\" hostname=? addr=? terminal=? res=failed"
        );
    }

    #[test]
    fn a_local_terminal_names_this_machine() {
        let on = |tty: &'static [u8], rhost: Option<&'static [u8]>| {
            let m = message(AUTH, 0, b"m", &Subject { user: None, rhost, tty: Some(tty) }, &w(None, None));
            m.split(' ').filter(|f| f.starts_with("hostname=") || f.starts_with("addr=")).collect::<Vec<_>>().join(" ")
        };
        assert_eq!(on(b"/dev/tty1", None), "hostname=box addr=?");
        assert_eq!(on(b"tty1", Some(b"")), "hostname=box addr=?");
        assert_eq!(on(b"pts/0", None), "hostname=box addr=?");
        assert_eq!(on(b"/dev/pts/0", None), "hostname=box addr=?");
        assert_eq!(on(b"/dev/hvc0", None), "hostname=? addr=?");
        assert_eq!(on(b"ssh", None), "hostname=? addr=?");
        assert_eq!(on(b"tty1", Some(b"10.0.0.1")), "hostname=10.0.0.1 addr=10.0.0.1");
    }

    #[test]
    fn awkward_values_are_hex() {
        let subject = Subject { user: Some(b"a b"), rhost: Some(b""), tty: Some(b"") };
        assert_eq!(
            message(AUTH, 0, b"pam_permit,pam_unix", &subject, &w(Some(b"/opt/my app/x"), Some(b"tty1"))),
            "op=PAM:authentication grantors=pam_permit,pam_unix acct=612062 exe=2F6F70742F6D79206170702F78 hostname=? addr=? terminal=? res=success"
        );
        let long = [b'u'; 40];
        let m = message(AUTH, 0, b"m", &Subject { user: Some(&long), ..Subject::default() }, &w(None, None));
        assert!(m.contains(&format!("acct=\"{}\" ", "u".repeat(32))), "{m}");
    }

    #[test]
    fn kinds() {
        assert_eq!(Event::Call { op: Op::OpenSession, flags: 0 }.kind(), (AUDIT_USER_START, "session_open"));
        assert_eq!(Event::Call { op: Op::CloseSession, flags: 0 }.kind(), (AUDIT_USER_END, "session_close"));
        assert_eq!(Event::Call { op: Op::AcctMgmt, flags: 0 }.kind(), (AUDIT_USER_ACCT, "accounting"));
        assert_eq!(Event::Call { op: Op::Chauthtok, flags: 0 }.kind(), (AUDIT_USER_CHAUTHTOK, "chauthtok"));
        let cred = |flags| Event::Call { op: Op::Setcred, flags }.kind().0;
        assert_eq!(cred(PAM_ESTABLISH_CRED), AUDIT_CRED_ACQ);
        assert_eq!(cred(PAM_REINITIALIZE_CRED), AUDIT_CRED_REFR);
        assert_eq!(cred(PAM_REFRESH_CRED), AUDIT_CRED_REFR);
        assert_eq!(cred(PAM_DELETE_CRED), AUDIT_CRED_DISP);
        assert_eq!(cred(0), AUDIT_USER_ERR);
    }

    #[test]
    fn audit_status() {
        let req = status_request(3);
        assert_eq!(u32::from_ne_bytes([req[0], req[1], req[2], req[3]]), 16);
        assert_eq!(u16::from_ne_bytes([req[4], req[5]]), 1000);
        assert_eq!(u16::from_ne_bytes([req[6], req[7]]), NLM_F_REQUEST);
        assert_eq!(u32::from_ne_bytes([req[8], req[9], req[10], req[11]]), 3);

        // A status as the kernel sends it: header, then the fields.
        let mut status = vec![0u8; NLMSG_HDRLEN + 40];
        status[4..6].copy_from_slice(&AUDIT_GET.to_ne_bytes());
        status[NLMSG_HDRLEN + 4..NLMSG_HDRLEN + 8].copy_from_slice(&1u32.to_ne_bytes());
        assert_eq!(status_reply(&status), StatusReply::Daemon(0));
        status[NLMSG_HDRLEN + 12..NLMSG_HDRLEN + 16].copy_from_slice(&412u32.to_ne_bytes());
        assert_eq!(status_reply(&status), StatusReply::Daemon(412));
        // Cut short of the process id, it says nothing.
        assert_eq!(status_reply(&status[..NLMSG_HDRLEN + 14]), StatusReply::Other);

        let mut ack = vec![0u8; 36];
        ack[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        assert_eq!(status_reply(&ack), StatusReply::Other);
        ack[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(status_reply(&ack), StatusReply::Refused(1));
        // Some other message.
        status[4..6].copy_from_slice(&1305u16.to_ne_bytes());
        assert_eq!(status_reply(&status), StatusReply::Other);
        assert_eq!(status_reply(&[]), StatusReply::Other);
    }

    #[test]
    fn netlink_framing() {
        let m = frame(AUDIT_USER_AUTH, 7, "abc");
        assert_eq!(m.len(), 20);
        assert_eq!(u32::from_ne_bytes([m[0], m[1], m[2], m[3]]), 20);
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), 1100);
        assert_eq!(u16::from_ne_bytes([m[6], m[7]]), 5);
        assert_eq!(&m[16..], b"abc\0");
        assert_eq!(frame(1100, 1, "abcd").len(), 24);

        let mut ack = vec![0u8; 36];
        ack[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        assert_eq!(ack_error(&ack), Some(0));
        ack[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(ack_error(&ack), Some(-1));
        assert_eq!(ack_error(&ack[..8]), None);
    }
}
