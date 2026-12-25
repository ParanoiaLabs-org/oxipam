//! The daemon: accept connections, identify the peer, run transactions.
//!
//! One thread per connection. A connection is tied to at most one
//! transaction; a transaction can have several connections (a forked child
//! attaches with the token) and lives until the last one goes away.
#![forbid(unsafe_code)]

use oxipam_core::host::Host;
use oxipam_core::log::{Logger, Prio, SyslogLogger};
use oxipam_core::module::Conversation;
use oxipam_core::tx::Peer;
use oxipam_core::typestate::{DynTx, Tx};
use oxipam_proto::consts::{PAM_MAX_NUM_MSG, PAM_MAX_RESP_SIZE};
use oxipam_proto::delay::compute_delay;
use oxipam_proto::turns::{Channel, Phase};
use oxipam_proto::wire::{self, ConvMsg, Reply, Request, TOKEN_LEN};
use oxipam_proto::{Op, PamCode, Secret, ServiceName};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, UCred};
use std::collections::HashMap;
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Limits that keep one caller from exhausting the daemon.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Connections in total.
    pub max_connections: usize,
    /// Time allowed for the first message.
    pub hello_timeout: Duration,
    /// Apply the failure delay in the daemon for non-root peers.
    pub enforce_delay: bool,
    /// How long a privileged caller's transaction is kept after its last
    /// connection closed without `pam_end`, so that the caller can rejoin
    /// (a program that closed all its descriptors between two PAM calls).
    pub orphan_grace: Duration,
    /// Send module log lines to privileged callers, which log them as
    /// Linux-PAM's modules would have from inside them. Off: the daemon
    /// logs everything itself.
    pub log_to_client: bool,
    /// Where to log for a caller that was killed while its call ran.
    pub syslog: PathBuf,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_connections: 1024,
            hello_timeout: Duration::from_secs(10),
            enforce_delay: true,
            orphan_grace: Duration::from_secs(10),
            log_to_client: true,
            syslog: PathBuf::from("/dev/log"),
        }
    }
}

type Token = [u8; TOKEN_LEN];

struct Shared {
    tx: DynTx,
    connections: usize,
    /// `pam_end` was called.
    ended: bool,
    /// Counts the times the last connection went away, so that a reaper
    /// started for one of them does not act on a later one.
    orphaned: u64,
}

type Table = Arc<Mutex<HashMap<Token, Arc<Mutex<Shared>>>>>;

/// State shared by all connection threads.
pub struct Server {
    host: Arc<Host>,
    limits: Limits,
    table: Table,
    live: AtomicUsize,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic in a module poisons the lock; the transaction is marked
    // poisoned by DynTx itself, so carrying on with the data is safe.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Server {
    pub fn new(host: Arc<Host>, limits: Limits) -> Arc<Server> {
        Arc::new(Server { host, limits, table: Arc::new(Mutex::new(HashMap::new())), live: AtomicUsize::new(0) })
    }

    /// Accept connections forever.
    pub fn serve(self: &Arc<Server>, listener: UnixListener) -> io::Result<()> {
        // Connections inherit this, so that there is no moment in which a
        // message could arrive without its sender's credentials.
        rustix::net::sockopt::set_socket_passcred(&listener, true)?;
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(e) => {
                    self.host.log.log(Prio::Warning, &format!("accept failed: {e}"));
                    continue;
                }
            };
            if self.live.fetch_add(1, Ordering::SeqCst) >= self.limits.max_connections {
                self.live.fetch_sub(1, Ordering::SeqCst);
                self.host.log.log(Prio::Warning, "connection limit reached; refusing");
                continue;
            }
            let server = Arc::clone(self);
            let spawned = std::thread::Builder::new()
                .name("oxipam-conn".into())
                .stack_size(1 << 20)
                .spawn(move || {
                    let _guard = LiveGuard(&server.live);
                    server.connection(stream);
                });
            if spawned.is_err() {
                self.live.fetch_sub(1, Ordering::SeqCst);
            }
        }
        Ok(())
    }

    /// Serve one connection on this thread and return when it ends. This is
    /// the whole life of a private engine (`oxipamd --stdio`), which a root
    /// caller starts for itself when the system daemon cannot be reached.
    pub fn serve_one(&self, stream: UnixStream) {
        self.connection(stream);
    }

    /// Number of live transactions (for tests and status).
    pub fn transactions(&self) -> usize {
        lock(&self.table).len()
    }

    fn connection(&self, stream: UnixStream) {
        if let Err(e) = rustix::net::sockopt::set_socket_passcred(&stream, true) {
            self.host.log.log(Prio::Err, &format!("cannot ask for message credentials: {e}; connection refused"));
            return;
        }
        let mut conn = Conn { server: self, chan: Channel::new(stream, Phase::Fresh), peer: None, writer: None, tx: None, token: None };
        if let Err(e) = conn.run() {
            if e.kind() != io::ErrorKind::UnexpectedEof {
                self.host.log.log(Prio::Debug, &format!("connection ended: {e}"));
            }
        }
        conn.detach();
    }
}

struct LiveGuard<'a>(&'a AtomicUsize);

impl Drop for LiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Reads from the socket and notes who wrote what it read.
///
/// `SO_PEERCRED` names the process that connected. After a fork a child
/// holds the same socket, perhaps with fewer rights, and what it writes
/// looks the same. With `SO_PASSCRED` the kernel stamps every message with
/// the process that sent it, and never returns bytes of two senders from
/// one read.
struct CredReader<'a> {
    stream: &'a UnixStream,
    writer: Option<UCred>,
}

impl io::Read for CredReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let got = rustix::net::recvmsg(self.stream, &mut [io::IoSliceMut::new(buf)], &mut control, RecvFlags::CMSG_CLOEXEC)?;
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmCredentials(cred) = message {
                if self.writer.is_some_and(|w| w.pid != cred.pid) {
                    return Err(protocol("one message from two processes"));
                }
                self.writer = Some(cred);
            }
        }
        Ok(got.bytes)
    }
}

/// The next message, and who wrote it.
fn hear(chan: &mut Channel) -> io::Result<(Option<Request>, Option<UCred>)> {
    let mut writer = None;
    let request = chan.recv_with(|stream| {
        let mut reader = CredReader { stream, writer: None };
        let frame = wire::read_frame(&mut reader);
        writer = reader.writer;
        frame
    })?;
    Ok((request, writer))
}

struct Conn<'a> {
    server: &'a Server,
    chan: Channel,
    peer: Option<Peer>,
    /// The process that sent the last request.
    writer: Option<UCred>,
    tx: Option<Arc<Mutex<Shared>>>,
    token: Option<Token>,
}

fn protocol(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn new_token() -> io::Result<Token> {
    let mut t = [0u8; TOKEN_LEN];
    let mut filled = 0;
    while filled < t.len() {
        let n = rustix::rand::getrandom(&mut t[filled..], rustix::rand::GetRandomFlags::empty())?;
        filled += n;
    }
    Ok(t)
}

/// The inode number of a pidfd for `pid`, if pidfds have their own (the
/// pidfs file system, Linux 6.9 and later). On older kernels all pidfds
/// share one inode and the number says nothing.
///
/// `pid` comes from the socket's credentials, which the kernel recorded at
/// `connect`. Opening the pidfd afterwards leaves a gap in which that
/// process could exit and its number be reused; `SO_PEERPIDFD` would close
/// it and is the planned replacement.
fn pidfd_id(pid: rustix::process::Pid) -> Option<u64> {
    const PID_FS_MAGIC: u64 = 0x5049_4446;
    let fd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()?;
    if rustix::fs::fstatfs(&fd).ok()?.f_type as u64 != PID_FS_MAGIC {
        return None;
    }
    Some(rustix::fs::fstat(&fd).ok()?.st_ino)
}

impl Conn<'_> {
    fn send(&mut self, reply: &Reply) -> io::Result<()> {
        Ok(self.chan.send(reply)?)
    }

    fn refuse(&mut self, code: PamCode, text: &str) -> io::Result<()> {
        self.send(&Reply::Error { code: code.as_i32() as u32, text: text.as_bytes().to_vec() })
    }

    fn recv(&mut self) -> io::Result<Option<Request>> {
        let (request, writer) = hear(&mut self.chan)?;
        self.writer = writer;
        Ok(request)
    }

    /// Who sent the last request: `connected`, the process that made the
    /// connection, or a child that inherited it. A child is judged by its
    /// own real uid, as the kernel reports it. It does not keep the rights
    /// its parent had when it connected.
    fn sender(&self, connected: Peer) -> Peer {
        const NOBODY: u32 = 65534;
        let own = rustix::process::geteuid().as_raw();
        match self.writer {
            Some(w) if w.pid.as_raw_nonzero().get() == connected.pid => connected,
            Some(w) => {
                let (uid, gid) = (w.uid.as_raw(), w.gid.as_raw());
                Peer::new(uid, gid, w.pid.as_raw_nonzero().get(), uid, gid, own).with_pidfd_id(pidfd_id(w.pid))
            }
            // The kernel always says, once asked. If it did not, the
            // sender has no rights.
            None => Peer::new(NOBODY, NOBODY, 0, NOBODY, NOBODY, own),
        }
    }

    fn run(&mut self) -> io::Result<()> {
        // Who is this? The kernel says; the client cannot lie about it.
        let cred = rustix::net::sockopt::socket_peercred(self.chan.stream())?;
        let (euid, egid, pid) = (cred.uid.as_raw(), cred.gid.as_raw(), cred.pid.as_raw_nonzero().get());

        self.chan.stream().set_read_timeout(Some(self.server.limits.hello_timeout))?;
        let peer = match self.recv()? {
            Some(Request::Hello { version, ruid, rgid }) => {
                if version != wire::VERSION {
                    self.refuse(PamCode::Abort, "unsupported protocol version")?;
                    return Ok(());
                }
                Peer::new(euid, egid, pid, ruid, rgid, rustix::process::geteuid().as_raw())
                    .with_pidfd_id(pidfd_id(cred.pid))
            }
            Some(_) => return Err(protocol("expected hello")),
            None => return Ok(()),
        };
        self.chan.stream().set_read_timeout(None)?;
        self.peer = Some(peer);
        self.send(&Reply::HelloOk { version: wire::VERSION })?;

        let connected = peer;
        while let Some(req) = self.recv()? {
            let peer = self.sender(connected);
            match req {
                Request::Hello { .. } => return Err(protocol("second hello")),
                Request::Start { service, user, confdir } => self.start(peer, &service, user, confdir)?,
                Request::Attach { token } => self.attach(&token)?,
                Request::Call { op, flags, state } => self.call(peer, op, flags, &state)?,
                Request::ConvReply { .. } => return Err(protocol("conversation reply without a request")),
                Request::Applied { .. } => return Err(protocol("effect results without a request")),
                Request::End { status } => {
                    if let Some(shared) = &self.tx {
                        let mut s = lock(shared);
                        // What the modules' cleanups log goes where their
                        // other lines go.
                        let mut lines = Vec::new();
                        // A child that writes on the stream it inherited may
                        // have siblings on it that go on: then the
                        // transaction ends with the stream, not here.
                        let last = s.connections <= 1 && peer.pid == connected.pid;
                        s.tx.end(status, last, &mut |prio, line| lines.push((prio, line.to_owned())));
                        s.ended = true;
                        drop(s);
                        self.pass_on(peer, lines, "")?;
                    }
                    if peer.pid == connected.pid {
                        self.detach();
                    }
                    self.send(&Reply::Ended)?;
                }
            }
        }
        Ok(())
    }

    fn start(&mut self, peer: Peer, service: &[u8], user: Option<Vec<u8>>, confdir: Option<Vec<u8>>) -> io::Result<()> {
        if self.tx.is_some() {
            return self.refuse(PamCode::SystemErr, "connection already has a transaction");
        }
        let Ok(service) = ServiceName::normalise(service) else {
            return self.refuse(PamCode::SystemErr, "invalid service name");
        };
        // A configuration directory chosen by the caller is honoured only
        // for root: the stack runs with our privileges.
        let confdir = match confdir {
            None => None,
            Some(dir) => match peer.require_root() {
                Some(root) => Some((PathBuf::from(String::from_utf8_lossy(&dir).into_owned()), root)),
                None => {
                    self.server.host.log.log(
                        Prio::Notice,
                        &format!("uid {} asked for its own configuration directory; refused", peer.euid),
                    );
                    return self.refuse(PamCode::PermDenied, "confdir requires root");
                }
            },
        };
        let user = user.map(|u| String::from_utf8_lossy(&u).into_owned());
        let host = Arc::clone(&self.server.host);
        let mut lines = Vec::new();
        let started = Tx::start_logged(host, peer, service, user, confdir, &mut lines);
        self.pass_on(peer, lines, "PAM ")?;
        let mut tx = match started {
            Ok(tx) => DynTx::new(tx),
            Err(code) => return self.refuse(code, "failed to initialize handlers"),
        };
        let token = new_token()?;
        let state = tx.export_state();
        let shared = Arc::new(Mutex::new(Shared { tx, connections: 1, ended: false, orphaned: 0 }));
        lock(&self.server.table).insert(token, Arc::clone(&shared));
        self.tx = Some(shared);
        self.token = Some(token);
        self.send(&Reply::Started { token, state })
    }

    /// Log lines that Linux-PAM would have written from inside the
    /// application: to a privileged caller, which writes them down, else
    /// to our own log. `prefix` goes before each line sent to the caller.
    fn pass_on(&mut self, peer: Peer, lines: Vec<(Prio, String)>, prefix: &str) -> io::Result<()> {
        let to_client = self.server.limits.log_to_client && peer.is_root();
        for (prio, line) in lines {
            if to_client {
                let mut text = format!("{prefix}{line}").into_bytes();
                text.truncate(4096);
                self.send(&Reply::Log { prio: prio as u8, text })?;
            } else {
                self.server.host.log.log(prio, &line);
            }
        }
        Ok(())
    }

    fn attach(&mut self, token: &Token) -> io::Result<()> {
        if self.tx.is_some() {
            return self.refuse(PamCode::SystemErr, "connection already has a transaction");
        }
        let found = lock(&self.server.table).get(token).cloned();
        let Some(shared) = found else {
            return self.refuse(PamCode::SystemErr, "no such transaction");
        };
        let state = {
            let mut s = lock(&shared);
            s.connections += 1;
            s.tx.export_state()
        };
        self.tx = Some(shared);
        self.token = Some(*token);
        self.send(&Reply::Attached { state })
    }

    fn call(&mut self, peer: Peer, op: Op, flags: u32, state: &wire::State) -> io::Result<()> {
        let Some(shared) = self.tx.clone() else {
            return self.refuse(PamCode::SystemErr, "no transaction");
        };
        // One call at a time per transaction, whichever connection asks.
        let mut guard = lock(&shared);
        guard.tx.set_peer(peer);
        let (code, extras) = match guard.tx.apply_client_state(state) {
            Err(code) => (code.as_i32(), Default::default()),
            Ok(()) => {
                let limits = &self.server.limits;
                let caller = Caller::of(peer.pid, self.chan.stream());
                let mut conv = SocketConv {
                    chan: &mut self.chan,
                    asked_by: self.writer.map(|w| w.pid),
                    log_to_client: limits.log_to_client,
                    in_its_name: None,
                    caller,
                    syslog: &limits.syslog,
                    closing: op == Op::CloseSession,
                    broken: None,
                };
                // An unprivileged process closing the session it inherited:
                // do not leave it to the process to write down what was
                // done with our rights. It could keep quiet, and systemd
                // kills (sd-pam) before it gets round to it.
                if limits.log_to_client && !peer.is_root() {
                    conv.in_its_name = conv.caller.logger(&limits.syslog);
                }
                let code = guard.tx.call(op, flags, &mut conv);
                if let Some(e) = conv.broken.take() {
                    return Err(e);
                }
                (code, guard.tx.take_extras())
            }
        };
        let new_state = guard.tx.export_state();
        drop(guard);

        // A root peer applies the failure delay itself (it may have its own
        // delay callback). Anyone else waits here, where it cannot be
        // skipped, and is told nothing.
        let mut delay = extras.delay;
        if !peer.is_root() {
            if matches!(op, Op::Authenticate | Op::Chauthtok)
                && code != PamCode::Success.as_i32()
                && self.server.limits.enforce_delay
            {
                if let Some(usec) = delay.filter(|d| *d > 0) {
                    let seed = (self.server.host.now)() as u32;
                    std::thread::sleep(Duration::from_micros(u64::from(compute_delay(seed, usec))));
                }
            }
            delay = None;
        }

        // Effects went to the client while the stack ran (`SocketConv::apply`).
        debug_assert!(extras.effects.is_empty());
        // Who granted the result is for the audit record, which only a
        // privileged caller can write.
        let grantors = if peer.is_root() { extras.grantors.join(",").into_bytes() } else { Vec::new() };
        self.send(&Reply::Result { code: code as u32, state: new_state, delay, grantors })
    }

    /// Leave the transaction; the last connection out ends it.
    fn detach(&mut self) {
        let (Some(shared), Some(token)) = (self.tx.take(), self.token.take()) else { return };
        let mut live = lock(&self.server.table);
        let mut s = lock(&shared);
        s.connections = s.connections.saturating_sub(1);
        if s.connections > 0 {
            return;
        }
        let grace = self.server.limits.orphan_grace;
        let privileged = self.peer.is_some_and(|p| p.is_root());
        if s.ended || !privileged || grace.is_zero() {
            live.remove(&token);
            return;
        }
        // The connection was lost without `pam_end`. Keep the transaction
        // for a moment: the caller may have closed our descriptor by
        // accident and come back with the token. Only for privileged
        // callers, so that nobody can make the daemon hoard transactions.
        s.orphaned += 1;
        let mark = s.orphaned;
        let table = Arc::clone(&self.server.table);
        drop(s);
        drop(live);
        let reaper = std::thread::Builder::new().name("oxipam-orphan".into()).stack_size(64 << 10).spawn(move || {
            std::thread::sleep(grace);
            let mut table = lock(&table);
            let abandoned = table.get(&token).is_some_and(|sh| {
                let s = lock(sh);
                s.connections == 0 && s.orphaned == mark
            });
            if abandoned {
                table.remove(&token);
            }
        });
        if reaper.is_err() {
            lock(&self.server.table).remove(&token);
        }
    }
}

/// The conversation function, relayed over the socket to the client.
struct SocketConv<'a> {
    chan: &'a mut Channel,
    /// The process that made the call, and the only one whose answers
    /// count.
    asked_by: Option<rustix::process::Pid>,
    /// `Limits::log_to_client`.
    log_to_client: bool,
    /// The caller's name, for `in_its_name`; read while it is alive.
    caller: Caller,
    /// `Limits::syslog`.
    syslog: &'a Path,
    /// Writes log lines to the system log in the caller's name: for an
    /// unprivileged caller from the start, for a privileged one from the
    /// first line that could not be delivered because it was killed. The
    /// call runs to its end here, so what it did belongs in the log.
    in_its_name: Option<SyslogLogger>,
    /// Whether this call closes a session.
    closing: bool,
    /// Set when the connection failed mid-conversation.
    broken: Option<io::Error>,
}

/// What a process would sign its log lines with.
struct Caller {
    pid: i32,
    name: String,
}

impl Caller {
    /// The name that the process left on its socket when it claimed an
    /// inherited stream, else the kernel's name for it. Either is the
    /// process's own choice. `/dev/log` lets anyone choose a name too, so
    /// it is worth as much there as it ever was.
    fn of(pid: i32, stream: &UnixStream) -> Caller {
        let name = Caller::claimed(pid, stream)
            .or_else(|| std::fs::read(format!("/proc/{pid}/comm")).ok())
            .unwrap_or_default();
        let name = String::from_utf8_lossy(name.trim_ascii_end())
            .chars()
            .map(|c| if c.is_control() || c.is_whitespace() || matches!(c, '[' | ']' | ':') { '_' } else { c })
            .collect::<String>();
        Caller { pid, name: if name.is_empty() { "oxipamd".to_owned() } else { name } }
    }

    /// `oxipam-heir PID NONCE NAME` (`claim` in the shim).
    fn claimed(pid: i32, stream: &UnixStream) -> Option<Vec<u8>> {
        let addr = stream.peer_addr().ok()?;
        let rest = addr.as_abstract_name()?.strip_prefix(b"oxipam-heir ")?;
        let mut parts = rest.splitn(3, |b| *b == b' ');
        let by = std::str::from_utf8(parts.next()?).ok()?.parse::<i32>().ok()?;
        let name = parts.nth(1)?;
        (by == pid && !name.is_empty()).then(|| name.to_vec())
    }

    fn logger(&self, syslog: &Path) -> Option<SyslogLogger> {
        SyslogLogger::on_behalf(syslog, &self.name, u32::try_from(self.pid).unwrap_or(0), Prio::Debug).ok()
    }
}

impl SocketConv<'_> {
    /// Say `question` and wait for the answer, which must come from the
    /// process that made the call. After a fork others may hold the same
    /// socket, perhaps with fewer rights: they are not to answer a prompt
    /// for it, or say that its process was changed.
    fn ask(&mut self, question: &Reply) -> io::Result<Request> {
        self.chan.send(question)?;
        let (answer, writer) = hear(self.chan)?;
        let answer = answer.ok_or(io::ErrorKind::UnexpectedEof)?;
        if writer.map(|w| w.pid) != self.asked_by {
            return Err(protocol("the answer came from another process"));
        }
        Ok(answer)
    }

    fn exchange(&mut self, msgs: &[ConvMsg]) -> io::Result<Result<Vec<Option<Secret>>, PamCode>> {
        match self.ask(&Reply::Conv { msgs: msgs.to_vec() })? {
            Request::ConvReply { rc: 0, replies } => {
                if replies.len() != msgs.len() || replies.iter().flatten().any(|r| r.len() > 8 * PAM_MAX_RESP_SIZE) {
                    Ok(Err(PamCode::ConvErr))
                } else {
                    Ok(Ok(replies))
                }
            }
            Request::ConvReply { rc, .. } => Ok(Err(match PamCode::from_u32(rc) {
                Some(c @ (PamCode::ConvAgain | PamCode::BufErr | PamCode::ConvErr)) => c,
                _ => PamCode::ConvErr,
            })),
            _ => Err(protocol("expected a conversation reply")),
        }
    }
}

impl SocketConv<'_> {
    fn exchange_apply(&mut self, effects: &[wire::Effect]) -> io::Result<Vec<u32>> {
        match self.ask(&Reply::Apply { effects: effects.to_vec() })? {
            Request::Applied { results } if results.len() == effects.len() => Ok(results),
            _ => Err(protocol("expected one result per effect")),
        }
    }
}

impl Conversation for SocketConv<'_> {
    fn log(&mut self, prio: Prio, line: &str) -> bool {
        if let Some(log) = &self.in_its_name {
            log.log(prio, line);
            return true;
        }
        if self.broken.is_some() {
            // The caller went away in a conversation. With Linux-PAM the
            // module would have died with it and logged nothing.
            return true;
        }
        if !self.log_to_client {
            return false;
        }
        let mut text = line.as_bytes().to_vec();
        text.truncate(4096);
        match self.chan.send(&Reply::Log { prio: prio as u8, text }).map_err(io::Error::from) {
            Ok(()) => true,
            Err(e) => {
                self.broken = Some(e);
                self.in_its_name = self.caller.logger(self.syslog);
                match &self.in_its_name {
                    Some(log) => {
                        log.log(prio, line);
                        true
                    }
                    None => false,
                }
            }
        }
    }

    fn apply(&mut self, effects: &[wire::Effect]) -> Option<Vec<u32>> {
        const EIO: u32 = 5;
        // A caller that is dead by the time its session is closed has
        // nothing left to undo: its limits went with it, and logind
        // releases a session whose leader is gone. That is no failure.
        // When a session is being opened it is one.
        let gone = vec![if self.closing { 0 } else { EIO }; effects.len()];
        if self.broken.is_some() {
            return Some(gone);
        }
        match self.exchange_apply(effects) {
            Ok(results) => Some(results),
            Err(e) => {
                self.broken = Some(e);
                Some(gone)
            }
        }
    }

    fn converse(&mut self, msgs: &[ConvMsg]) -> Result<Vec<Option<Secret>>, PamCode> {
        if self.broken.is_some() || msgs.is_empty() || msgs.len() > PAM_MAX_NUM_MSG {
            return Err(PamCode::ConvErr);
        }
        match self.exchange(msgs) {
            Ok(r) => r,
            Err(e) => {
                self.broken = Some(e);
                Err(PamCode::ConvErr)
            }
        }
    }
}
