//! The connection to the daemon: framing and the request/reply sequence.

use oxipam_proto::consts::{DEFAULT_SOCKET, SOCKET_ENV};
use oxipam_proto::wire::{self, ConvMsg, Effect, Reply, Request, State, TOKEN_LEN, WireError};
use oxipam_proto::talk::TalkError;
use oxipam_proto::turns::{Channel, Phase};
use oxipam_proto::{Op, PamCode, Secret};
use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum Error {
    /// The daemon could not be reached or the connection broke.
    Io(io::Error),
    /// The connection was already dead when a call was to be sent: the
    /// daemon has seen nothing of this call.
    NotSent(io::Error),
    /// The daemon sent something that does not decode.
    Wire(WireError),
    /// The daemon refused the request before running any stack.
    Refused { code: i32, text: String },
    /// The daemon sent a well-formed message that makes no sense here.
    Protocol(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "oxipam daemon unreachable: {e}"),
            Error::NotSent(e) => write!(f, "connection to the oxipam daemon was lost: {e}"),
            Error::Wire(e) => write!(f, "bad message from oxipam daemon: {e}"),
            Error::Refused { code, text } => write!(f, "refused ({code}): {text}"),
            Error::Protocol(what) => write!(f, "protocol error: {what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e)
    }
}

impl From<WireError> for Error {
    fn from(e: WireError) -> Error {
        Error::Wire(e)
    }
}

impl From<TalkError> for Error {
    fn from(e: TalkError) -> Error {
        match e {
            TalkError::Io(e) => Error::Io(e),
            TalkError::Wire(e) => Error::Wire(e),
            TalkError::NotOurTurn => Error::Protocol("not the time for this request"),
            TalkError::NotTheirTurn => Error::Protocol("unexpected reply"),
        }
    }
}

impl Error {
    /// The PAM code an application should see for this error.
    pub fn pam_code(&self) -> i32 {
        match self {
            Error::Refused { code, .. } => *code,
            // The daemon being down means nobody can be authenticated.
            Error::Io(_) | Error::NotSent(_) => PamCode::AuthinfoUnavail.as_i32(),
            Error::Wire(_) | Error::Protocol(_) => PamCode::Abort.as_i32(),
        }
    }
}

/// How the client answers the daemon's conversation requests.
pub trait Converse {
    /// One reply per message, or the conversation function's error code.
    fn converse(&mut self, msgs: &[ConvMsg]) -> Result<Vec<Option<Secret>>, i32>;

    /// Apply process effects to this process, now. One result per effect:
    /// 0, an `errno`, or [`wire::EFFECT_DEFERRED`].
    fn apply(&mut self, effects: &[Effect]) -> Vec<u32>;

    /// A module's log line, to be logged by this process (syslog level,
    /// text). The default drops it.
    fn log(&mut self, _prio: u8, _text: &[u8]) {}
}

/// What a stack call returned.
#[derive(Debug)]
pub struct CallResult {
    pub code: i32,
    pub state: State,
    /// Failure delay modules requested during the call.
    pub delay: Option<u32>,
    /// The modules whose success the result rests on, for the audit
    /// record (`audit::record`).
    pub grantors: Vec<u8>,
}

/// Whom the client accepts as the daemon.
///
/// The answer "authenticated" is only worth something if it comes from the
/// real daemon, so the client checks who is listening, with the same kernel
/// mechanism the daemon uses on it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trust {
    /// The listener must run as root. Always used for the system socket.
    RootOnly,
    /// The listener may also run as the caller's own user. For tests and
    /// development; never used by a setuid program.
    RootOrSelf,
}

/// The system socket. An override from the environment is a decision for
/// the caller (see the shim), because in a setuid program the environment
/// belongs to the invoker.
pub fn socket_path() -> PathBuf {
    PathBuf::from(DEFAULT_SOCKET)
}

/// The override named by `OXIPAM_SOCKET`, if set. Callers must not use this
/// in a setuid, setgid or capability-carrying process.
pub fn socket_override() -> Option<PathBuf> {
    std::env::var_os(SOCKET_ENV).filter(|p| !p.is_empty()).map(PathBuf::from)
}

pub struct Connection {
    chan: Channel,
    /// Device and inode of the socket, to recognise it later.
    ident: Option<(u64, u64)>,
    /// See `take_logs`.
    logs: Vec<(u8, Vec<u8>)>,
}

fn ident_of(stream: &UnixStream) -> Option<(u64, u64)> {
    let st = rustix::fs::fstat(stream).ok()?;
    Some((st.st_dev, st.st_ino))
}

impl Connection {
    /// Connect, check who is listening, and say hello.
    pub fn connect(path: &Path, trust: Trust) -> Result<Connection, Error> {
        Connection::adopt(UnixStream::connect(path)?, trust)
    }

    /// Use an already connected stream: check who is on the other end, and
    /// say hello. For a socket pair the kernel reports whoever made the
    /// pair, so an engine the caller started itself passes as the caller.
    pub fn adopt(stream: UnixStream, trust: Trust) -> Result<Connection, Error> {
        let listener_uid = rustix::net::sockopt::socket_peercred(&stream)
            .map_err(|e| Error::Io(e.into()))?
            .uid
            .as_raw();
        let ok = listener_uid == 0
            || (trust == Trust::RootOrSelf && listener_uid == rustix::process::geteuid().as_raw());
        if !ok {
            return Err(Error::Protocol("socket is not served by a trusted daemon"));
        }
        let ident = ident_of(&stream);
        let mut c = Connection { chan: Channel::new(stream, Phase::Fresh), ident, logs: Vec::new() };
        let ruid = rustix::process::getuid().as_raw();
        let rgid = rustix::process::getgid().as_raw();
        match c.roundtrip(&Request::Hello { version: wire::VERSION, ruid, rgid })? {
            Reply::HelloOk { version } if version == wire::VERSION => Ok(c),
            Reply::HelloOk { .. } => Err(Error::Protocol("daemon speaks another protocol version")),
            other => Err(unexpected(other)),
        }
    }

    /// Is the descriptor still the socket this connection was made with?
    ///
    /// The library lives inside programs it does not control. A program
    /// may close every descriptor it does not know (`closefrom`) between
    /// two PAM calls, as it could with Linux-PAM, which keeps none open;
    /// the number may then be reused for one of the program's own files.
    /// Writing a request there would put it, password and all, into that
    /// file. Callers check this before every use.
    pub fn intact(&self) -> bool {
        self.ident.is_some() && ident_of(self.chan.stream()) == self.ident
    }

    /// Bind our end to an abstract name. Succeeds once in the life of the
    /// socket, whichever of the processes sharing it tries.
    pub fn bind_once(&self, name: &[u8]) -> bool {
        rustix::net::SocketAddrUnix::new_abstract_name(name).is_ok_and(|a| rustix::net::bind(self.chan.stream(), &a).is_ok())
    }

    /// Forget the connection without closing its descriptor, which is no
    /// longer ours to close (see [`Connection::intact`]).
    pub fn abandon(self) {
        use std::os::fd::IntoRawFd;
        let _ = self.chan.into_stream().into_raw_fd();
    }

    fn send(&mut self, req: &Request) -> Result<(), Error> {
        Ok(self.chan.send(req)?)
    }

    fn recv(&mut self) -> Result<Reply, Error> {
        Ok(self.chan.recv()?)
    }

    fn roundtrip(&mut self, req: &Request) -> Result<Reply, Error> {
        self.send(req)?;
        loop {
            match self.recv()? {
                Reply::Log { prio, text } => self.logs.push((prio, text)),
                reply => return Ok(reply),
            }
        }
    }

    /// `pam_start`.
    pub fn start(
        &mut self,
        service: &[u8],
        user: Option<&[u8]>,
        confdir: Option<&[u8]>,
    ) -> Result<([u8; TOKEN_LEN], State), Error> {
        let req = Request::Start {
            service: service.to_vec(),
            user: user.map(<[u8]>::to_vec),
            confdir: confdir.map(<[u8]>::to_vec),
        };
        match self.roundtrip(&req)? {
            Reply::Started { token, state } => Ok((token, state)),
            other => Err(unexpected(other)),
        }
    }

    /// Join a transaction started on another connection.
    pub fn attach(&mut self, token: &[u8; TOKEN_LEN]) -> Result<State, Error> {
        match self.roundtrip(&Request::Attach { token: *token })? {
            Reply::Attached { state } => Ok(state),
            other => Err(unexpected(other)),
        }
    }

    /// Run one stack function, answering conversation requests on the way.
    pub fn call(&mut self, op: Op, flags: u32, state: &State, conv: &mut dyn Converse) -> Result<CallResult, Error> {
        self.send(&Request::Call { op, flags, state: state.clone() }).map_err(|e| match e {
            Error::Io(io) => Error::NotSent(io),
            other => other,
        })?;
        loop {
            match self.recv()? {
                Reply::Conv { msgs } => {
                    let reply = match conv.converse(&msgs) {
                        Ok(replies) => Request::ConvReply { rc: 0, replies },
                        Err(code) => {
                            // A conversation function must not fail with
                            // "success".
                            let rc = if code == 0 { PamCode::ConvErr.as_i32() } else { code };
                            Request::ConvReply { rc: rc as u32, replies: Vec::new() }
                        }
                    };
                    self.send(&reply)?;
                }
                Reply::Log { prio, text } => conv.log(prio, &text),
                Reply::Apply { effects } => {
                    let results = conv.apply(&effects);
                    if results.len() != effects.len() {
                        return Err(Error::Protocol("one result per effect"));
                    }
                    self.send(&Request::Applied { results })?;
                }
                Reply::Result { code, state, delay, grantors } => {
                    return Ok(CallResult { code: code as i32, state, delay, grantors });
                }
                other => return Err(unexpected(other)),
            }
        }
    }

    /// `pam_end`. What the modules' cleanups log is in `take_logs`
    /// afterwards.
    pub fn end(&mut self, status: u32) -> Result<(), Error> {
        match self.roundtrip(&Request::End { status })? {
            Reply::Ended => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    /// Log lines the engine sent for this process to write down outside a
    /// call (while starting and ending a transaction): syslog level and
    /// text. Lines sent during a call go to `Converse::log` instead.
    pub fn take_logs(&mut self) -> Vec<(u8, Vec<u8>)> {
        std::mem::take(&mut self.logs)
    }
}

fn unexpected(reply: Reply) -> Error {
    match reply {
        Reply::Error { code, text } => Error::Refused { code: code as i32, text: String::from_utf8_lossy(&text).into_owned() },
        _ => Error::Protocol("unexpected reply"),
    }
}
