//! The legal order of PAM calls, in types.
//!
//! ```text
//!            authenticate            acct_mgmt = SUCCESS
//!  Fresh ───────────────► Authenticated ──────────────► Authorized ──open_session──► InSession
//!    │                        │  ▲                          ▲ │                         │
//!    │ assume_authenticated   │  │ acct_mgmt =              │ └────────close_session────┘
//!    │ (RootPeer)             │  │ NEW_AUTHTOK_REQD         │
//!    └────────────────────────┘  ▼                          │ chauthtok = SUCCESS
//!                          PasswordExpired ─────────────────┘
//! ```
//!
//! Each arrow is a method that consumes the transaction in one state and
//! returns it in another. A method that does not exist on a state cannot be
//! called on it: `open_session` exists only on `Tx<Authorized>`.
//!
//! Three kinds of step need a [`RootPeer`] token, which only a peer with
//! effective uid 0 can produce:
//!
//! - skipping a step (`assume_*`), which programs such as cron and
//!   key-based sshd legitimately do;
//! - anything that acts on the system beyond answering "is this the user":
//!   opening or closing a session, changing a password;
//! - authenticating as somebody else. A non-root peer can only check its own
//!   password, the rule `unix_chkpwd` enforces for classic PAM.
//!
//! [`DynTx`] is the same machine with the state held at run time. The daemon
//! needs it because requests arrive over a socket; it reaches every state
//! only through the typed methods, so it cannot do anything the types rule
//! out.

use crate::host::Host;
use crate::log::Prio;
use crate::module::Conversation;
use crate::tx::{CallExtras, Peer, RootPeer, TxCore};
use crate::userdb;
use oxipam_proto::wire;
use oxipam_proto::{Op, PamCode, ServiceName};
use std::marker::PhantomData;
use std::path::PathBuf;
use std::sync::Arc;

const SUCCESS: i32 = PamCode::Success as i32;
const NEW_AUTHTOK_REQD: i32 = PamCode::NewAuthtokReqd as i32;
const PERM_DENIED: i32 = PamCode::PermDenied as i32;

/// Nothing is known about the user yet.
#[derive(Debug)]
pub struct Fresh;
/// The authentication stack succeeded, or a root peer vouched for the user.
#[derive(Debug)]
pub struct Authenticated;
/// Authenticated, but the account stack demands a new password first.
#[derive(Debug)]
pub struct PasswordExpired;
/// The account stack succeeded: this user may use this service now.
#[derive(Debug)]
pub struct Authorized;
/// A session is open.
#[derive(Debug)]
pub struct InSession;

/// A transaction in state `S`.
pub struct Tx<S> {
    core: TxCore,
    _state: PhantomData<S>,
}

/// A step that did not advance: the transaction in the state it falls back
/// to, and the PAM code to report.
pub struct Refused<S> {
    pub tx: Tx<S>,
    pub code: i32,
}

/// Outcome of the account stack.
pub enum Account {
    Valid(Tx<Authorized>),
    /// `PAM_NEW_AUTHTOK_REQD`.
    MustChangePassword(Tx<PasswordExpired>),
    Denied(Refused<Authenticated>),
}

fn to<S, T>(tx: Tx<S>) -> Tx<T> {
    Tx { core: tx.core, _state: PhantomData }
}

impl Tx<Fresh> {
    /// `pam_start`. Only a root peer may name a configuration directory:
    /// the daemon runs modules with its own privileges, so letting any
    /// caller choose the configuration would be a privilege escalation.
    pub fn start(
        host: Arc<Host>,
        peer: Peer,
        service: ServiceName,
        user: Option<String>,
        confdir: Option<(PathBuf, RootPeer)>,
    ) -> Result<Tx<Fresh>, PamCode> {
        let mut lines = Vec::new();
        let log = Arc::clone(&host.log);
        let started = Self::start_logged(host, peer, service, user, confdir, &mut lines);
        for (prio, line) in lines {
            log.log(prio, &line);
        }
        started
    }

    /// `start`, with what libpam logs while reading the configuration
    /// ("adding faulty module: ...") handed to the caller in `lines`
    /// instead of written to the host's log. Linux-PAM writes these lines
    /// from inside the application, so the daemon passes them on to it.
    pub fn start_logged(
        host: Arc<Host>,
        peer: Peer,
        service: ServiceName,
        user: Option<String>,
        confdir: Option<(PathBuf, RootPeer)>,
        lines: &mut Vec<(Prio, String)>,
    ) -> Result<Tx<Fresh>, PamCode> {
        let core = TxCore::start(host, peer, service, user, confdir.map(|(p, _)| p), lines)?;
        Ok(Tx { core, _state: PhantomData })
    }

    /// Run the authentication stack.
    pub fn authenticate(mut self, flags: u32, conv: &mut dyn Conversation) -> Result<Tx<Authenticated>, Refused<Fresh>> {
        let code = guarded_authenticate(&mut self.core, flags, conv);
        if code == SUCCESS { Ok(to(self)) } else { Err(Refused { tx: self, code }) }
    }

    /// Treat the user as authenticated without running the stack. This is
    /// what cron, `su` run by root and key-based sshd do.
    pub fn assume_authenticated(self, _root: RootPeer) -> Tx<Authenticated> {
        self.core.host.log.log(Prio::Info, "authentication skipped by a root peer");
        to(self)
    }
}

impl Tx<Authenticated> {
    /// Run the account stack.
    pub fn acct_mgmt(mut self, flags: u32, conv: &mut dyn Conversation) -> Account {
        match self.core.acct_mgmt(flags, conv) {
            SUCCESS => Account::Valid(to(self)),
            NEW_AUTHTOK_REQD => Account::MustChangePassword(to(self)),
            code => Account::Denied(Refused { tx: self, code }),
        }
    }

    /// Skip the account stack.
    pub fn assume_authorized(self, _root: RootPeer) -> Tx<Authorized> {
        self.core.host.log.log(Prio::Info, "account check skipped by a root peer");
        to(self)
    }
}

impl Tx<PasswordExpired> {
    /// Change the password; success makes the account usable.
    pub fn chauthtok(
        mut self,
        _root: RootPeer,
        flags: u32,
        conv: &mut dyn Conversation,
    ) -> Result<Tx<Authorized>, Refused<PasswordExpired>> {
        let code = self.core.chauthtok(flags, conv);
        if code == SUCCESS { Ok(to(self)) } else { Err(Refused { tx: self, code }) }
    }

    /// Run the account stack again.
    pub fn recheck(self) -> Tx<Authenticated> {
        to(self)
    }

    pub fn assume_authorized(self, _root: RootPeer) -> Tx<Authorized> {
        self.core.host.log.log(Prio::Info, "expired password ignored by a root peer");
        to(self)
    }
}

impl Tx<Authorized> {
    /// Open a session.
    pub fn open_session(
        mut self,
        _root: RootPeer,
        flags: u32,
        conv: &mut dyn Conversation,
    ) -> Result<Tx<InSession>, Refused<Authorized>> {
        let code = self.core.open_session(flags, conv);
        if code == SUCCESS { Ok(to(self)) } else { Err(Refused { tx: self, code }) }
    }

    /// Run the account stack again.
    pub fn recheck(self) -> Tx<Authenticated> {
        to(self)
    }

    /// Treat a session as open without running the stack, so that it can be
    /// closed. Linux-PAM allows `pam_close_session` on a handle that never
    /// opened one.
    pub fn assume_session(self, _root: RootPeer) -> Tx<InSession> {
        to(self)
    }
}

impl Tx<InSession> {
    /// Close the session. The session counts as closed whatever the stack
    /// returns.
    ///
    /// No root token is asked for: only a privileged peer can have opened
    /// the session (that is what `InSession` means, and what the Lean
    /// model proves about the run-time table), and whoever holds the
    /// handle of an open session may end it. systemd relies on this: the
    /// helper it forks for a user's service manager drops to the user and
    /// later calls `pam_close_session` on the handle it inherited.
    pub fn close_session(mut self, flags: u32, conv: &mut dyn Conversation) -> (Tx<Authorized>, i32) {
        // For the length of this call an unprivileged closer is treated
        // as the heir of the peer that opened the session: it is sent the
        // modules' log lines and process effects, as that peer would be.
        self.core.inherited = !self.core.peer().is_root();
        let code = self.core.close_session(flags, conv);
        self.core.inherited = false;
        (to(self), code)
    }

    /// `pam_open_session` again on an open session; the state stays.
    pub fn reopen(&mut self, _root: RootPeer, flags: u32, conv: &mut dyn Conversation) -> i32 {
        self.core.open_session(flags, conv)
    }

    /// Run the account stack without leaving the session.
    pub fn acct_mgmt(&mut self, flags: u32, conv: &mut dyn Conversation) -> i32 {
        self.core.acct_mgmt(flags, conv)
    }

    /// Re-authenticate inside the session (a screen lock, for example).
    pub fn reauthenticate(&mut self, flags: u32, conv: &mut dyn Conversation) -> i32 {
        guarded_authenticate(&mut self.core, flags, conv)
    }
}

/// States in which credentials make sense.
pub trait HasIdentity {}
impl HasIdentity for Authenticated {}
impl HasIdentity for PasswordExpired {}
impl HasIdentity for Authorized {}
impl HasIdentity for InSession {}

impl<S: HasIdentity> Tx<S> {
    /// `pam_setcred`. For a non-root peer the stack runs but its process
    /// effects are discarded (see `TxCore::take_extras`).
    pub fn setcred(&mut self, flags: u32, conv: &mut dyn Conversation) -> i32 {
        self.core.setcred(flags, conv)
    }
}

/// States from which re-running authentication is a plain repeat.
impl Tx<Authenticated> {
    pub fn reauthenticate(mut self, flags: u32, conv: &mut dyn Conversation) -> Result<Tx<Authenticated>, Refused<Fresh>> {
        let code = guarded_authenticate(&mut self.core, flags, conv);
        if code == SUCCESS { Ok(self) } else { Err(Refused { tx: to(self), code }) }
    }
}

impl Tx<PasswordExpired> {
    pub fn reauthenticate(mut self, flags: u32, conv: &mut dyn Conversation) -> Result<Tx<Authenticated>, Refused<Fresh>> {
        let code = guarded_authenticate(&mut self.core, flags, conv);
        if code == SUCCESS { Ok(to(self)) } else { Err(Refused { tx: to(self), code }) }
    }
}

impl Tx<Authorized> {
    pub fn reauthenticate(mut self, flags: u32, conv: &mut dyn Conversation) -> Result<Tx<Authorized>, Refused<Fresh>> {
        let code = guarded_authenticate(&mut self.core, flags, conv);
        if code == SUCCESS { Ok(self) } else { Err(Refused { tx: to(self), code }) }
    }
}

impl<S> Tx<S> {
    /// `pam_chauthtok` without a state change. Changing a password writes
    /// to the account database with the daemon's privileges, so it always
    /// needs a root peer (`passwd` is setuid root).
    pub fn chauthtok_in_place(&mut self, _root: RootPeer, flags: u32, conv: &mut dyn Conversation) -> i32 {
        self.core.chauthtok(flags, conv)
    }

    pub fn core(&self) -> &TxCore {
        &self.core
    }

    pub fn set_peer(&mut self, peer: Peer) {
        self.core.set_peer(peer);
    }

    /// See `TxCore::apply_client_state`; `settled`: past `Fresh`.
    fn apply_client_state(&mut self, st: &wire::State, settled: bool) -> Result<(), PamCode> {
        self.core.apply_client_state(st, settled)
    }

    pub fn export_state(&self) -> wire::State {
        self.core.export_state()
    }

    pub fn take_extras(&mut self) -> CallExtras {
        self.core.take_extras()
    }
}

/// `pam_authenticate`, with the rule that a non-root peer can only
/// authenticate as itself.
fn guarded_authenticate(core: &mut TxCore, flags: u32, conv: &mut dyn Conversation) -> i32 {
    let own_name = if core.peer().is_root() {
        None
    } else {
        let uid = core.peer().euid;
        let name = userdb::name_of_uid(&core.host.paths, uid);
        match (&name, core.items().user.as_deref()) {
            (Some(own), Some(asked)) if own == asked => {}
            _ => {
                core.host.log.log(
                    Prio::Notice,
                    &format!("uid {uid} may only authenticate as itself; refused"),
                );
                return PERM_DENIED;
            }
        }
        name
    };
    let code = core.authenticate(flags, conv);
    // A module may have changed PAM_USER during the stack.
    if let Some(own) = own_name {
        if code == SUCCESS && core.items().user.as_deref() != Some(own.as_str()) {
            core.host.log.log(Prio::Notice, "user changed during authentication for a non-root peer; refused");
            return PERM_DENIED;
        }
    }
    code
}

/// The transaction with its state held at run time.
pub enum DynTx {
    Fresh(Tx<Fresh>),
    Authenticated(Tx<Authenticated>),
    PasswordExpired(Tx<PasswordExpired>),
    Authorized(Tx<Authorized>),
    InSession(Tx<InSession>),
    /// Only observable if a module panicked mid-transition.
    Poisoned,
}

impl DynTx {
    pub fn new(tx: Tx<Fresh>) -> DynTx {
        DynTx::Fresh(tx)
    }

    pub fn state_name(&self) -> &'static str {
        match self {
            DynTx::Fresh(_) => "fresh",
            DynTx::Authenticated(_) => "authenticated",
            DynTx::PasswordExpired(_) => "password-expired",
            DynTx::Authorized(_) => "authorized",
            DynTx::InSession(_) => "in-session",
            DynTx::Poisoned => "poisoned",
        }
    }

    fn with<R>(&mut self, f: impl FnOnce(&mut dyn AnyTx) -> R) -> Option<R> {
        match self {
            DynTx::Fresh(t) => Some(f(t)),
            DynTx::Authenticated(t) => Some(f(t)),
            DynTx::PasswordExpired(t) => Some(f(t)),
            DynTx::Authorized(t) => Some(f(t)),
            DynTx::InSession(t) => Some(f(t)),
            DynTx::Poisoned => None,
        }
    }

    pub fn set_peer(&mut self, peer: Peer) {
        self.with(|t| t.set_peer_dyn(peer));
    }

    /// Take over the state the client sent with a call, as far as the
    /// current peer may change it.
    pub fn apply_client_state(&mut self, st: &wire::State) -> Result<(), PamCode> {
        let settled = !matches!(self, DynTx::Fresh(_));
        self.with(|t| t.apply_dyn(st, settled)).unwrap_or(Err(PamCode::Abort))
    }

    pub fn export_state(&mut self) -> wire::State {
        self.with(|t| t.export_dyn()).unwrap_or_default()
    }

    pub fn take_extras(&mut self) -> CallExtras {
        self.with(|t| t.extras_dyn()).unwrap_or_default()
    }

    fn peer(&mut self) -> Option<Peer> {
        self.with(|t| t.peer_dyn())
    }

    /// `pam_end` from one of the processes holding the transaction; see
    /// `TxCore::end`.
    pub fn end(&mut self, status: u32, last: bool, log: &mut dyn FnMut(crate::log::Prio, &str)) {
        self.with(|t| t.end_dyn(status, last, log));
    }

    /// Run one of the six stack functions the way the C API allows: in any
    /// order for a root peer, and only along the arrows for anyone else.
    pub fn call(&mut self, op: Op, flags: u32, conv: &mut dyn Conversation) -> i32 {
        let Some(peer) = self.peer() else { return PamCode::Abort.as_i32() };
        let root = peer.require_root();
        let cur = std::mem::replace(self, DynTx::Poisoned);
        let (next, code) = step(cur, op, flags, conv, root);
        *self = next;
        code
    }
}

/// Bring a transaction to `Authenticated` using a root token.
fn lift_to_authenticated(tx: DynTx, root: RootPeer) -> Result<Tx<Authenticated>, DynTx> {
    match tx {
        DynTx::Fresh(t) => Ok(t.assume_authenticated(root)),
        DynTx::Authenticated(t) => Ok(t),
        other => Err(other),
    }
}

/// Bring a transaction to `Authorized` using a root token.
fn lift_to_authorized(tx: DynTx, root: RootPeer) -> Result<Tx<Authorized>, DynTx> {
    match tx {
        DynTx::Fresh(t) => Ok(t.assume_authenticated(root).assume_authorized(root)),
        DynTx::Authenticated(t) => Ok(t.assume_authorized(root)),
        DynTx::PasswordExpired(t) => Ok(t.assume_authorized(root)),
        DynTx::Authorized(t) => Ok(t),
        other => Err(other),
    }
}

fn account(outcome: Account) -> (DynTx, i32) {
    match outcome {
        Account::Valid(t) => (DynTx::Authorized(t), SUCCESS),
        Account::MustChangePassword(t) => (DynTx::PasswordExpired(t), NEW_AUTHTOK_REQD),
        Account::Denied(r) => (DynTx::Authenticated(r.tx), r.code),
    }
}

fn step(cur: DynTx, op: Op, flags: u32, conv: &mut dyn Conversation, root: Option<RootPeer>) -> (DynTx, i32) {
    match op {
        Op::Authenticate => match cur {
            DynTx::Fresh(t) => match t.authenticate(flags, conv) {
                Ok(t) => (DynTx::Authenticated(t), SUCCESS),
                Err(r) => (DynTx::Fresh(r.tx), r.code),
            },
            DynTx::Authenticated(t) => match t.reauthenticate(flags, conv) {
                Ok(t) => (DynTx::Authenticated(t), SUCCESS),
                Err(r) => (DynTx::Fresh(r.tx), r.code),
            },
            DynTx::PasswordExpired(t) => match t.reauthenticate(flags, conv) {
                Ok(t) => (DynTx::Authenticated(t), SUCCESS),
                Err(r) => (DynTx::Fresh(r.tx), r.code),
            },
            DynTx::Authorized(t) => match t.reauthenticate(flags, conv) {
                Ok(t) => (DynTx::Authorized(t), SUCCESS),
                Err(r) => (DynTx::Fresh(r.tx), r.code),
            },
            DynTx::InSession(mut t) => {
                let code = t.reauthenticate(flags, conv);
                (DynTx::InSession(t), code)
            }
            DynTx::Poisoned => (DynTx::Poisoned, PamCode::Abort.as_i32()),
        },

        Op::AcctMgmt => match cur {
            DynTx::Fresh(t) => match root {
                Some(root) => account(t.assume_authenticated(root).acct_mgmt(flags, conv)),
                None => (DynTx::Fresh(t), PERM_DENIED),
            },
            DynTx::Authenticated(t) => account(t.acct_mgmt(flags, conv)),
            DynTx::PasswordExpired(t) => account(t.recheck().acct_mgmt(flags, conv)),
            DynTx::Authorized(t) => account(t.recheck().acct_mgmt(flags, conv)),
            DynTx::InSession(mut t) => {
                let code = t.acct_mgmt(flags, conv);
                (DynTx::InSession(t), code)
            }
            DynTx::Poisoned => (DynTx::Poisoned, PamCode::Abort.as_i32()),
        },

        Op::Setcred => match cur {
            DynTx::Fresh(t) => match root {
                Some(root) => {
                    let mut t = t.assume_authenticated(root);
                    let code = t.setcred(flags, conv);
                    (DynTx::Authenticated(t), code)
                }
                None => (DynTx::Fresh(t), PERM_DENIED),
            },
            DynTx::Authenticated(mut t) => {
                let code = t.setcred(flags, conv);
                (DynTx::Authenticated(t), code)
            }
            DynTx::PasswordExpired(mut t) => {
                let code = t.setcred(flags, conv);
                (DynTx::PasswordExpired(t), code)
            }
            DynTx::Authorized(mut t) => {
                let code = t.setcred(flags, conv);
                (DynTx::Authorized(t), code)
            }
            DynTx::InSession(mut t) => {
                let code = t.setcred(flags, conv);
                (DynTx::InSession(t), code)
            }
            DynTx::Poisoned => (DynTx::Poisoned, PamCode::Abort.as_i32()),
        },

        Op::OpenSession => {
            let Some(root) = root else { return (cur, PERM_DENIED) };
            match cur {
                DynTx::InSession(mut t) => {
                    let code = t.reopen(root, flags, conv);
                    (DynTx::InSession(t), code)
                }
                other => match lift_to_authorized(other, root) {
                    Ok(t) => match t.open_session(root, flags, conv) {
                        Ok(t) => (DynTx::InSession(t), SUCCESS),
                        Err(r) => (DynTx::Authorized(r.tx), r.code),
                    },
                    Err(other) => (other, PamCode::Abort.as_i32()),
                },
            }
        }

        Op::CloseSession => {
            let session = match (cur, root) {
                // An open session may be closed by whoever holds it.
                (DynTx::InSession(t), _) => t,
                (other, None) => return (other, PERM_DENIED),
                (other, Some(root)) => match lift_to_authorized(other, root) {
                    Ok(t) => t.assume_session(root),
                    Err(other) => return (other, PamCode::Abort.as_i32()),
                },
            };
            let (t, code) = session.close_session(flags, conv);
            (DynTx::Authorized(t), code)
        }

        Op::Chauthtok => {
            let Some(root) = root else { return (cur, PERM_DENIED) };
            match cur {
                DynTx::Fresh(mut t) => {
                    let code = t.chauthtok_in_place(root, flags, conv);
                    (DynTx::Fresh(t), code)
                }
                DynTx::Authenticated(mut t) => {
                    let code = t.chauthtok_in_place(root, flags, conv);
                    (DynTx::Authenticated(t), code)
                }
                DynTx::PasswordExpired(t) => match t.chauthtok(root, flags, conv) {
                    Ok(t) => (DynTx::Authorized(t), SUCCESS),
                    Err(r) => (DynTx::PasswordExpired(r.tx), r.code),
                },
                DynTx::Authorized(mut t) => {
                    let code = t.chauthtok_in_place(root, flags, conv);
                    (DynTx::Authorized(t), code)
                }
                DynTx::InSession(mut t) => {
                    let code = t.chauthtok_in_place(root, flags, conv);
                    (DynTx::InSession(t), code)
                }
                DynTx::Poisoned => (DynTx::Poisoned, PamCode::Abort.as_i32()),
            }
        }
    }
}

// `lift_to_authenticated` documents the edge; the setcred arm inlines it.
#[allow(dead_code)]
fn _edges(tx: DynTx, root: RootPeer) -> Result<Tx<Authenticated>, DynTx> {
    lift_to_authenticated(tx, root)
}

/// State-independent access, so `DynTx` does not repeat itself five times.
trait AnyTx {
    fn set_peer_dyn(&mut self, peer: Peer);
    fn apply_dyn(&mut self, st: &wire::State, settled: bool) -> Result<(), PamCode>;
    fn export_dyn(&self) -> wire::State;
    fn extras_dyn(&mut self) -> CallExtras;
    fn peer_dyn(&self) -> Peer;
    fn end_dyn(&mut self, status: u32, last: bool, log: &mut dyn FnMut(crate::log::Prio, &str));
}

impl<S> AnyTx for Tx<S> {
    fn set_peer_dyn(&mut self, peer: Peer) {
        self.set_peer(peer);
    }
    fn apply_dyn(&mut self, st: &wire::State, settled: bool) -> Result<(), PamCode> {
        self.apply_client_state(st, settled)
    }
    fn export_dyn(&self) -> wire::State {
        self.export_state()
    }
    fn extras_dyn(&mut self) -> CallExtras {
        self.take_extras()
    }
    fn peer_dyn(&self) -> Peer {
        *self.core.peer()
    }
    fn end_dyn(&mut self, status: u32, last: bool, log: &mut dyn FnMut(crate::log::Prio, &str)) {
        self.core.end(status, last, log);
    }
}
