//! The wire format between a client (the libpam shim or the typed client)
//! and the daemon.
//!
//! A frame is a little-endian `u32` length followed by that many payload
//! bytes. A payload is one tag byte and then the message's fields in order.
//! Field encodings:
//!
//! - `u8`, `u32`, `u64`: little endian, fixed width
//! - bytes: `u32` length, then the bytes
//! - option: one byte, 0 (absent) or 1 (present, value follows); any other
//!   value is an error
//! - list: `u32` count, then the elements
//!
//! Decoding must consume the payload exactly. Together with the option rule
//! this makes the encoding canonical: one message, one byte string. The Lean
//! model in `lean/Oxipam/Wire.lean` states and proves round-trip and
//! canonicity for this scheme.

use crate::consts::Op;
use crate::secret::Secret;
use std::io::{self, Read, Write};
use zeroize::Zeroize;

/// Protocol version carried in `Hello`.
pub const VERSION: u32 = 2;

/// Largest payload either side accepts.
pub const MAX_FRAME: usize = 1 << 20;
/// Largest single byte string.
pub const MAX_BYTES: usize = 1 << 16;
/// Largest list.
pub const MAX_LIST: usize = 4096;
/// Size of the transaction token.
pub const TOKEN_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WireError {
    Truncated,
    Trailing,
    TooLong,
    BadTag,
    BadOption,
    BadValue,
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            WireError::Truncated => "message truncated",
            WireError::Trailing => "trailing bytes after message",
            WireError::TooLong => "length over limit",
            WireError::BadTag => "unknown message tag",
            WireError::BadOption => "option byte not 0 or 1",
            WireError::BadValue => "field value out of range",
        })
    }
}

impl std::error::Error for WireError {}

impl From<WireError> for io::Error {
    fn from(e: WireError) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, e)
    }
}

/// Bounds-checked cursor over a payload.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn u64(&mut self) -> Result<u64, WireError> {
        let s = self.take(8)?;
        Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], WireError> {
        let n = self.u32()? as usize;
        if n > MAX_BYTES {
            return Err(WireError::TooLong);
        }
        self.take(n)
    }

    pub fn opt<T>(
        &mut self,
        f: impl FnOnce(&mut Reader<'a>) -> Result<T, WireError>,
    ) -> Result<Option<T>, WireError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(f(self)?)),
            _ => Err(WireError::BadOption),
        }
    }

    pub fn list<T>(
        &mut self,
        mut f: impl FnMut(&mut Reader<'a>) -> Result<T, WireError>,
    ) -> Result<Vec<T>, WireError> {
        let n = self.u32()? as usize;
        if n > MAX_LIST {
            return Err(WireError::TooLong);
        }
        let mut v = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            v.push(f(self)?);
        }
        Ok(v)
    }

    pub fn finish(self) -> Result<(), WireError> {
        if self.pos == self.buf.len() { Ok(()) } else { Err(WireError::Trailing) }
    }
}

/// Payload builder. The buffer is wiped on drop because it may hold secrets.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer { buf: Vec::with_capacity(128) }
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }

    pub fn opt<T>(&mut self, v: Option<&T>, f: impl FnOnce(&mut Writer, &T)) {
        match v {
            None => self.u8(0),
            Some(x) => {
                self.u8(1);
                f(self, x);
            }
        }
    }

    pub fn list<T>(&mut self, v: &[T], mut f: impl FnMut(&mut Writer, &T)) {
        self.u32(v.len() as u32);
        for x in v {
            f(self, x);
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

pub(crate) fn check_len(n: usize, max: usize) -> Result<(), WireError> {
    if n > max { Err(WireError::TooLong) } else { Ok(()) }
}

/// The part of a transaction both sides see: items an application may read,
/// and the PAM environment. AUTHTOK and OLDAUTHTOK are deliberately absent.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct State {
    pub service: Vec<u8>,
    pub user: Option<Vec<u8>>,
    pub tty: Option<Vec<u8>>,
    pub rhost: Option<Vec<u8>>,
    pub ruser: Option<Vec<u8>>,
    pub user_prompt: Option<Vec<u8>>,
    pub xdisplay: Option<Vec<u8>>,
    pub authtok_type: Option<Vec<u8>>,
    /// X authentication data: (name, data).
    pub xauth: Option<(Vec<u8>, Vec<u8>)>,
    /// `NAME=VALUE` strings in order.
    pub env: Vec<Vec<u8>>,
}

impl State {
    pub(crate) fn encode(&self, w: &mut Writer) {
        w.bytes(&self.service);
        for item in [
            &self.user,
            &self.tty,
            &self.rhost,
            &self.ruser,
            &self.user_prompt,
            &self.xdisplay,
            &self.authtok_type,
        ] {
            w.opt(item.as_ref(), |w, b| w.bytes(b));
        }
        w.opt(self.xauth.as_ref(), |w, (n, d)| {
            w.bytes(n);
            w.bytes(d);
        });
        w.list(&self.env, |w, e| w.bytes(e));
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<State, WireError> {
        let service = r.bytes()?.to_vec();
        let mut items: [Option<Vec<u8>>; 7] = Default::default();
        for slot in &mut items {
            *slot = r.opt(|r| Ok(r.bytes()?.to_vec()))?;
        }
        let [user, tty, rhost, ruser, user_prompt, xdisplay, authtok_type] = items;
        let xauth = r.opt(|r| Ok((r.bytes()?.to_vec(), r.bytes()?.to_vec())))?;
        let env = r.list(|r| Ok(r.bytes()?.to_vec()))?;
        Ok(State { service, user, tty, rhost, ruser, user_prompt, xdisplay, authtok_type, xauth, env })
    }

    pub(crate) fn check(&self) -> Result<(), WireError> {
        check_len(self.service.len(), MAX_BYTES)?;
        for item in [
            &self.user,
            &self.tty,
            &self.rhost,
            &self.ruser,
            &self.user_prompt,
            &self.xdisplay,
            &self.authtok_type,
        ]
        .into_iter()
        .flatten()
        {
            check_len(item.len(), MAX_BYTES)?;
        }
        if let Some((n, d)) = &self.xauth {
            check_len(n.len(), MAX_BYTES)?;
            check_len(d.len(), MAX_BYTES)?;
        }
        check_len(self.env.len(), MAX_LIST)?;
        for e in &self.env {
            check_len(e.len(), MAX_BYTES)?;
        }
        Ok(())
    }
}

/// One conversation message from a module to the user.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConvMsg {
    pub style: u32,
    pub text: Vec<u8>,
}

/// Something the daemon asks the client to do to its own process.
///
/// This enum is closed on purpose. It is the complete list of things a
/// daemon can make an application process do.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Effect {
    /// `setrlimit(resource, {soft, hard})`; `u64::MAX` is "unlimited".
    SetRlimit { resource: u32, soft: u64, hard: u64 },
    /// `setpriority(PRIO_PROCESS, 0, nice)`; two's complement in a `u32`.
    SetPriority { nice: u32 },
    /// `umask(mode)`.
    SetUmask { mode: u32 },
    /// `pam_loginuid`: make `uid` the audit login uid of the calling process,
    /// unless it is that already. [`LOGINUID_NONE`] if this process has no
    /// login uid that could be set; otherwise the `errno` of opening the
    /// file or, with [`LOGINUID_WRITING`] added, of writing to it.
    SetLoginUid { uid: u32 },
    /// `setgroups(gids)`.
    SetGroups { gids: Vec<u32> },
    /// `pam_keyinit`: give this process a session keyring of its own, owned
    /// by the user (`uid`, `gid`), unless it made one earlier or has one
    /// that is not the user's default one. `flags` are the `KEYRING_*`
    /// bits. What was made, how many sessions are open and whether the
    /// keyring is to be revoked in the end is remembered by the client,
    /// per handle, as the C module remembers it per process: a daemon
    /// restart or a fork does not change whose keyring it is. A failure
    /// to act as the user for this is marked [`KEYRING_GID_FAILED`] or
    /// [`KEYRING_UID_FAILED`].
    JoinSessionKeyring { uid: u32, gid: u32, flags: u32 },
    /// Revoke that keyring, if one was made, some `JoinSessionKeyring` said
    /// `KEYRING_REVOKE` and (with `KEYRING_SESSION`) this closes the last
    /// session. [`KEYRING_NONE`] if there was nothing to do.
    RevokeSessionKeyring { flags: u32 },
    /// Keep the n-th file descriptor passed with this frame open until the
    /// session closes or the handle ends.
    HoldFd { index: u32 },
    /// `prctl(PR_SET_NO_NEW_PRIVS, 1)`: irreversible, by design.
    NoNewPrivs,
    /// Make these capabilities (a bit mask) the inheritable and the ambient
    /// set, minus whatever the bounding set lacks. The kernel only raises
    /// what the process already has in its permitted set, so this cannot
    /// give a process anything new.
    SetAmbientCaps { mask: u64 },
    /// Tell systemd-logind that the session with this id is ending
    /// (`io.systemd.Login.ReleaseSession`). logind accepts that only from
    /// a process inside the session, so the daemon cannot say it for the
    /// application.
    ReleaseLogindSession { id: Vec<u8> },
    /// `pam_loginuid require_auditd`: a question, not a change. Succeeds
    /// if the kernel says an audit daemon is registered with it;
    /// [`AUDITD_NONE`] if it says there is none, [`AUDITD_NO_AUDIT`] if
    /// it has no audit system to ask, another `errno` if asking failed
    /// otherwise. The kernel answers whoever asks according to
    /// that process's capabilities and process-id namespace, and the
    /// engine may be confined in ways the application is not, so the
    /// application asks.
    RequireAuditd,
}

impl Effect {
    /// Whether the effect asks the calling process something and changes
    /// nothing. Such an effect cannot be applied later: its result is all
    /// there is to it.
    pub fn is_question(&self) -> bool {
        matches!(self, Effect::RequireAuditd)
    }
}

/// Make a new keyring even if the process has one that is not the user's
/// default one.
pub const KEYRING_FORCE: u32 = 1;
/// The keyring is to be revoked at the end. Once said, it holds for every
/// keyring this handle makes, also by a later call that does not say it.
pub const KEYRING_REVOKE: u32 = 2;
/// Asked for by a session being opened or closed, not by `pam_setcred`:
/// the client counts the sessions that are open.
pub const KEYRING_SESSION: u32 = 4;
/// In `JoinSessionKeyring`: take note of the other bits, but make no
/// keyring. For a call that failed before it knew whose keyring it would
/// be; `uid` and `gid` mean nothing then.
pub const KEYRING_NOTE_ONLY: u32 = 8;

/// Result of `RevokeSessionKeyring` when nothing was revoked (`ENODATA`,
/// which the kernel's key calls do not return).
pub const KEYRING_NONE: u32 = 61;
/// Added to the `errno` in a result of `JoinSessionKeyring`: the calling
/// thread could not take the user's gid for the time it needed it.
pub const KEYRING_GID_FAILED: u32 = 1 << 16;
/// The same for the user's uid.
pub const KEYRING_UID_FAILED: u32 = 1 << 17;
/// Result of `SetLoginUid` when the process has no login uid to set
/// (`ENOENT`): the kernel keeps none, or the process is in a user
/// namespace and the kernel does not let it set one there.
pub const LOGINUID_NONE: u32 = 2;
/// Added to the `errno` in a result of `SetLoginUid`: the file was opened
/// and writing the value to it failed.
pub const LOGINUID_WRITING: u32 = 1 << 16;
/// Result of `RequireAuditd` when the kernel was asked and no audit daemon
/// is registered (`ESRCH`).
pub const AUDITD_NONE: u32 = 3;
/// Result of `RequireAuditd` when the kernel has no audit system that this
/// process could ask (`EPROTONOSUPPORT`): it was built without one, or the
/// process is in a user namespace, where the kernel answers no such
/// question.
pub const AUDITD_NO_AUDIT: u32 = 93;

/// In `Request::Applied`: the client will apply this effect itself, later.
pub const EFFECT_DEFERRED: u32 = u32::MAX;

fn check_effects(effects: &[Effect]) -> Result<(), WireError> {
    check_len(effects.len(), MAX_LIST)?;
    for e in effects {
        // The reader limits every list; so must the writer, or it could
        // produce a frame its peer refuses.
        match e {
            Effect::SetGroups { gids } => check_len(gids.len(), MAX_LIST)?,
            Effect::ReleaseLogindSession { id } => check_len(id.len(), MAX_BYTES)?,
            _ => {}
        }
    }
    Ok(())
}

impl Effect {
    fn encode(&self, w: &mut Writer) {
        match self {
            Effect::SetRlimit { resource, soft, hard } => {
                w.u8(1);
                w.u32(*resource);
                w.u64(*soft);
                w.u64(*hard);
            }
            Effect::SetPriority { nice } => {
                w.u8(2);
                w.u32(*nice);
            }
            Effect::SetUmask { mode } => {
                w.u8(3);
                w.u32(*mode);
            }
            Effect::SetLoginUid { uid } => {
                w.u8(4);
                w.u32(*uid);
            }
            Effect::SetGroups { gids } => {
                w.u8(5);
                w.list(gids, |w, g| w.u32(*g));
            }
            Effect::JoinSessionKeyring { uid, gid, flags } => {
                w.u8(11);
                w.u32(*uid);
                w.u32(*gid);
                w.u32(*flags);
            }
            Effect::RevokeSessionKeyring { flags } => {
                w.u8(12);
                w.u32(*flags);
            }
            Effect::HoldFd { index } => {
                w.u8(7);
                w.u32(*index);
            }
            Effect::NoNewPrivs => w.u8(8),
            Effect::SetAmbientCaps { mask } => {
                w.u8(9);
                w.u64(*mask);
            }
            Effect::ReleaseLogindSession { id } => {
                w.u8(10);
                w.bytes(id);
            }
            Effect::RequireAuditd => w.u8(13),
        }
    }

    fn decode(r: &mut Reader<'_>) -> Result<Effect, WireError> {
        Ok(match r.u8()? {
            1 => Effect::SetRlimit { resource: r.u32()?, soft: r.u64()?, hard: r.u64()? },
            2 => Effect::SetPriority { nice: r.u32()? },
            3 => Effect::SetUmask { mode: r.u32()? },
            4 => Effect::SetLoginUid { uid: r.u32()? },
            5 => Effect::SetGroups { gids: r.list(|r| r.u32())? },
            // 6 was a simpler NewSessionKeyring that nothing ever sent.
            7 => Effect::HoldFd { index: r.u32()? },
            8 => Effect::NoNewPrivs,
            9 => Effect::SetAmbientCaps { mask: r.u64()? },
            10 => Effect::ReleaseLogindSession { id: r.bytes()?.to_vec() },
            11 => Effect::JoinSessionKeyring { uid: r.u32()?, gid: r.u32()?, flags: r.u32()? },
            12 => Effect::RevokeSessionKeyring { flags: r.u32()? },
            13 => Effect::RequireAuditd,
            _ => return Err(WireError::BadTag),
        })
    }
}

/// Client to daemon.
#[derive(Debug)]
pub enum Request {
    /// First message on every connection. `ruid`/`rgid` are the caller's real
    /// ids; the daemon believes them only from an effective-root peer.
    Hello { version: u32, ruid: u32, rgid: u32 },
    /// Begin a transaction (`pam_start`).
    Start { service: Vec<u8>, user: Option<Vec<u8>>, confdir: Option<Vec<u8>> },
    /// Join a transaction started on another connection (after `fork`).
    Attach { token: [u8; TOKEN_LEN] },
    /// Run one of the six stacks.
    Call { op: Op, flags: u32, state: State },
    /// Answer to `Reply::Conv`. `rc` is what the conversation function
    /// returned.
    ConvReply { rc: u32, replies: Vec<Option<Secret>> },
    /// `pam_end`.
    End { status: u32 },
    /// Answer to `Reply::Apply`: one result per effect, in order. 0 means
    /// applied, [`EFFECT_DEFERRED`] means the client will apply it itself
    /// after the call, anything else is the `errno` of the failed attempt.
    Applied { results: Vec<u32> },
}

/// Daemon to client.
#[derive(Debug)]
pub enum Reply {
    HelloOk { version: u32 },
    Started { token: [u8; TOKEN_LEN], state: State },
    Attached { state: State },
    /// The stack needs the user. Answer with `Request::ConvReply`.
    Conv { msgs: Vec<ConvMsg> },
    /// A stack call finished.
    /// `delay` is the failure delay modules asked for during this call,
    /// if any (`pam_fail_delay`).
    ///
    /// `grantors` names, separated by commas, the modules whose success
    /// the result rests on. The caller puts them in the audit record it
    /// writes about the call, as libpam does; empty for a failure and for
    /// an unprivileged caller, which cannot write audit records.
    Result { code: u32, state: State, delay: Option<u32>, grantors: Vec<u8> },
    Ended,
    /// The request was refused before any stack ran. `code` is a PAM code.
    Error { code: u32, text: Vec<u8> },
    /// A module needs the calling process changed before the stack goes
    /// on, as a C module would have changed it on the spot. Answer with
    /// `Request::Applied`.
    Apply { effects: Vec<Effect> },
    /// A module logged something for a privileged caller; `prio` is a
    /// syslog level. The client writes it to the system log, where the
    /// line would have come from had the module run inside the
    /// application. No answer.
    Log { prio: u8, text: Vec<u8> },
}

impl Request {
    pub fn encode(&self) -> Result<Writer, WireError> {
        let mut w = Writer::new();
        match self {
            Request::Hello { version, ruid, rgid } => {
                w.u8(1);
                w.u32(*version);
                w.u32(*ruid);
                w.u32(*rgid);
            }
            Request::Start { service, user, confdir } => {
                check_len(service.len(), MAX_BYTES)?;
                check_len(user.as_ref().map_or(0, Vec::len), MAX_BYTES)?;
                check_len(confdir.as_ref().map_or(0, Vec::len), MAX_BYTES)?;
                w.u8(2);
                w.bytes(service);
                w.opt(user.as_ref(), |w, b| w.bytes(b));
                w.opt(confdir.as_ref(), |w, b| w.bytes(b));
            }
            Request::Attach { token } => {
                w.u8(3);
                w.buf.extend_from_slice(token);
            }
            Request::Call { op, flags, state } => {
                state.check()?;
                w.u8(4);
                w.u8(*op as u8);
                w.u32(*flags);
                state.encode(&mut w);
            }
            Request::ConvReply { rc, replies } => {
                check_len(replies.len(), MAX_LIST)?;
                for r in replies.iter().flatten() {
                    check_len(r.len(), MAX_BYTES)?;
                }
                w.u8(5);
                w.u32(*rc);
                w.list(replies, |w, r| w.opt(r.as_ref(), |w, s| w.bytes(s.expose())));
            }
            Request::End { status } => {
                w.u8(6);
                w.u32(*status);
            }
            Request::Applied { results } => {
                check_len(results.len(), MAX_LIST)?;
                w.u8(7);
                w.list(results, |w, r| w.u32(*r));
            }
        }
        check_len(w.buf.len(), MAX_FRAME)?;
        Ok(w)
    }

    pub fn decode(payload: &[u8]) -> Result<Request, WireError> {
        let mut r = Reader::new(payload);
        let msg = match r.u8()? {
            1 => Request::Hello { version: r.u32()?, ruid: r.u32()?, rgid: r.u32()? },
            2 => Request::Start {
                service: r.bytes()?.to_vec(),
                user: r.opt(|r| Ok(r.bytes()?.to_vec()))?,
                confdir: r.opt(|r| Ok(r.bytes()?.to_vec()))?,
            },
            3 => {
                let mut token = [0u8; TOKEN_LEN];
                token.copy_from_slice(r.take(TOKEN_LEN)?);
                Request::Attach { token }
            }
            4 => {
                let op = Op::from_u8(r.u8()?).ok_or(WireError::BadValue)?;
                Request::Call { op, flags: r.u32()?, state: State::decode(&mut r)? }
            }
            5 => Request::ConvReply {
                rc: r.u32()?,
                replies: r.list(|r| r.opt(|r| Ok(Secret::from_slice(r.bytes()?))))?,
            },
            6 => Request::End { status: r.u32()? },
            7 => Request::Applied { results: r.list(|r| r.u32())? },
            _ => return Err(WireError::BadTag),
        };
        r.finish()?;
        Ok(msg)
    }
}

impl Reply {
    pub fn encode(&self) -> Result<Writer, WireError> {
        let mut w = Writer::new();
        match self {
            Reply::HelloOk { version } => {
                w.u8(1);
                w.u32(*version);
            }
            Reply::Started { token, state } => {
                state.check()?;
                w.u8(2);
                w.buf.extend_from_slice(token);
                state.encode(&mut w);
            }
            Reply::Attached { state } => {
                state.check()?;
                w.u8(3);
                state.encode(&mut w);
            }
            Reply::Conv { msgs } => {
                check_len(msgs.len(), MAX_LIST)?;
                for m in msgs {
                    check_len(m.text.len(), MAX_BYTES)?;
                }
                w.u8(4);
                w.list(msgs, |w, m| {
                    w.u32(m.style);
                    w.bytes(&m.text);
                });
            }
            Reply::Result { code, state, delay, grantors } => {
                state.check()?;
                check_len(grantors.len(), MAX_BYTES)?;
                w.u8(5);
                w.u32(*code);
                state.encode(&mut w);
                w.opt(delay.as_ref(), |w, d| w.u32(*d));
                w.bytes(grantors);
            }
            Reply::Ended => w.u8(6),
            Reply::Error { code, text } => {
                check_len(text.len(), MAX_BYTES)?;
                w.u8(7);
                w.u32(*code);
                w.bytes(text);
            }
            Reply::Apply { effects } => {
                check_effects(effects)?;
                w.u8(8);
                w.list(effects, |w, e| e.encode(w));
            }
            Reply::Log { prio, text } => {
                if *prio > 7 {
                    return Err(WireError::BadValue);
                }
                check_len(text.len(), MAX_BYTES)?;
                w.u8(9);
                w.u8(*prio);
                w.bytes(text);
            }
        }
        check_len(w.buf.len(), MAX_FRAME)?;
        Ok(w)
    }

    pub fn decode(payload: &[u8]) -> Result<Reply, WireError> {
        let mut r = Reader::new(payload);
        let msg = match r.u8()? {
            1 => Reply::HelloOk { version: r.u32()? },
            2 => {
                let mut token = [0u8; TOKEN_LEN];
                token.copy_from_slice(r.take(TOKEN_LEN)?);
                Reply::Started { token, state: State::decode(&mut r)? }
            }
            3 => Reply::Attached { state: State::decode(&mut r)? },
            4 => Reply::Conv {
                msgs: r.list(|r| Ok(ConvMsg { style: r.u32()?, text: r.bytes()?.to_vec() }))?,
            },
            5 => Reply::Result {
                code: r.u32()?,
                state: State::decode(&mut r)?,
                delay: r.opt(|r| r.u32())?,
                grantors: r.bytes()?.to_vec(),
            },
            6 => Reply::Ended,
            7 => Reply::Error { code: r.u32()?, text: r.bytes()?.to_vec() },
            8 => Reply::Apply { effects: r.list(Effect::decode)? },
            9 => {
                let prio = r.u8()?;
                if prio > 7 {
                    return Err(WireError::BadValue);
                }
                Reply::Log { prio, text: r.bytes()?.to_vec() }
            }
            _ => return Err(WireError::BadTag),
        };
        r.finish()?;
        Ok(msg)
    }
}

/// Write one frame.
pub fn write_frame(mut out: impl Write, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(WireError::TooLong.into());
    }
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    let res = out.write_all(&buf);
    buf.zeroize();
    res
}

/// Read one frame. `Ok(None)` means the peer closed the connection cleanly
/// before a frame started.
pub fn read_frame(mut inp: impl Read) -> io::Result<Option<Frame>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match inp.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(WireError::TooLong.into());
    }
    let mut frame = Frame(vec![0u8; n]);
    inp.read_exact(&mut frame.0)?;
    Ok(Some(frame))
}

/// A received payload; wiped on drop.
pub struct Frame(Vec<u8>);

impl Frame {
    pub fn payload(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state() -> State {
        State {
            service: b"sshd".to_vec(),
            user: Some(b"alice".to_vec()),
            tty: None,
            rhost: Some(b"198.51.100.7".to_vec()),
            ruser: None,
            user_prompt: None,
            xdisplay: None,
            authtok_type: Some(Vec::new()),
            xauth: Some((b"MIT-MAGIC-COOKIE-1".to_vec(), vec![0, 1, 2, 255])),
            env: vec![b"A=1".to_vec(), b"B=".to_vec()],
        }
    }

    #[test]
    fn request_roundtrip_is_canonical() {
        let reqs = [
            Request::Hello { version: VERSION, ruid: 1000, rgid: 100 },
            Request::Start { service: b"sudo".to_vec(), user: None, confdir: Some(b"/tmp/x".to_vec()) },
            Request::Attach { token: [7; TOKEN_LEN] },
            Request::Call { op: Op::Setcred, flags: 0x8002, state: sample_state() },
            Request::ConvReply { rc: 0, replies: vec![None, Some(Secret::from_slice(b"hunter2"))] },
            Request::End { status: 0x4000_0000 },
            Request::Applied { results: vec![0, 1, EFFECT_DEFERRED] },
        ];
        for req in reqs {
            let bytes = req.encode().unwrap();
            let back = Request::decode(bytes.as_slice()).unwrap();
            let again = back.encode().unwrap();
            assert_eq!(bytes.as_slice(), again.as_slice());
        }
    }

    #[test]
    fn reply_roundtrip_is_canonical() {
        let replies = [
            Reply::HelloOk { version: VERSION },
            Reply::Started { token: [9; TOKEN_LEN], state: sample_state() },
            Reply::Attached { state: State::default() },
            Reply::Conv { msgs: vec![ConvMsg { style: 1, text: b"Password: ".to_vec() }] },
            Reply::Result { code: 7, state: sample_state(), delay: Some(2_000_000), grantors: b"pam_unix,pam_permit".to_vec() },
            Reply::Apply {
                effects: vec![
                    Effect::SetRlimit { resource: 7, soft: 1024, hard: u64::MAX },
                    Effect::SetPriority { nice: (-5i32) as u32 },
                    Effect::SetUmask { mode: 0o027 },
                    Effect::SetLoginUid { uid: 1000 },
                    Effect::SetGroups { gids: vec![100, 27] },
                    Effect::JoinSessionKeyring { uid: 1000, gid: 100, flags: KEYRING_FORCE | KEYRING_SESSION },
                    Effect::RevokeSessionKeyring { flags: 0 },
                    Effect::HoldFd { index: 0 },
                    Effect::NoNewPrivs,
                    Effect::SetAmbientCaps { mask: 1 << 35 },
                    Effect::ReleaseLogindSession { id: b"42".to_vec() },
                    Effect::RequireAuditd,
                ],
            },
            Reply::Ended,
            Reply::Log { prio: 5, text: b"pam_unix(sshd:auth): authentication failure".to_vec() },
            Reply::Error { code: 6, text: b"no".to_vec() },
        ];
        for rep in replies {
            let bytes = rep.encode().unwrap();
            let back = Reply::decode(bytes.as_slice()).unwrap();
            let again = back.encode().unwrap();
            assert_eq!(bytes.as_slice(), again.as_slice());
        }
    }

    #[test]
    fn only_a_question_cannot_wait() {
        assert!(Effect::RequireAuditd.is_question());
        assert!(!Effect::SetLoginUid { uid: 0 }.is_question());
        assert!(!Effect::RevokeSessionKeyring { flags: 0 }.is_question());
        // The marks added to an `errno` leave every `errno` readable.
        assert_ne!(KEYRING_GID_FAILED, KEYRING_UID_FAILED);
        assert_eq!((KEYRING_GID_FAILED | KEYRING_UID_FAILED | LOGINUID_WRITING) & 0xffff, 0);
    }

    #[test]
    fn rejects_trailing_truncated_and_bad_option() {
        let bytes = Request::End { status: 0 }.encode().unwrap();
        let mut extra = bytes.as_slice().to_vec();
        extra.push(0);
        assert_eq!(Request::decode(&extra).unwrap_err(), WireError::Trailing);
        assert_eq!(Request::decode(&bytes.as_slice()[..3]).unwrap_err(), WireError::Truncated);
        // Start with option byte 2.
        let bad = [2u8, 0, 0, 0, 0, 2];
        assert_eq!(Request::decode(&bad).unwrap_err(), WireError::BadOption);
        assert_eq!(Request::decode(&[0x7f]).unwrap_err(), WireError::BadTag);
        assert_eq!(Request::decode(&[]).unwrap_err(), WireError::Truncated);
    }

    #[test]
    fn length_fields_cannot_overread() {
        // Start, service length claims 4 GiB.
        let bad = [2u8, 0xff, 0xff, 0xff, 0xff, 0, 0];
        assert_eq!(Request::decode(&bad).unwrap_err(), WireError::TooLong);
        // Within the limit but longer than the buffer.
        let bad = [2u8, 0x10, 0, 0, 0, b'a'];
        assert_eq!(Request::decode(&bad).unwrap_err(), WireError::Truncated);
    }

    #[test]
    fn frames() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"hello").unwrap();
        write_frame(&mut buf, b"").unwrap();
        let mut cur = std::io::Cursor::new(buf);
        assert_eq!(read_frame(&mut cur).unwrap().unwrap().payload(), b"hello");
        assert_eq!(read_frame(&mut cur).unwrap().unwrap().payload(), b"");
        assert!(read_frame(&mut cur).unwrap().is_none());
    }
}
