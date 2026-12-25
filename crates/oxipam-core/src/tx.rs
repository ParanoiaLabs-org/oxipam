//! The transaction: what `pam_handle_t` is in Linux-PAM.
//!
//! `TxCore` is the untyped engine. It ports `_pam_dispatch` and the six
//! entry points (`pam_auth.c`, `pam_account.c`, `pam_session.c`,
//! `pam_password.c`). It is `pub(crate)`-constructed only through the
//! typestate wrappers in [`crate::typestate`], which decide which of these
//! functions may be called when.

use crate::config::{self, ConfDirs, ModType, ServiceConfig};
use crate::eval::{self, Frozen, INVALID_RETVAL, Outcome, Suspended};
use crate::host::Host;
use crate::log::Prio;
use crate::module::{Conversation, Ctx};
use oxipam_proto::consts::*;
use oxipam_proto::delay::FailDelay;
use oxipam_proto::env::PamEnv;
use oxipam_proto::wire::{self, Effect};
use oxipam_proto::{Op, PamCode, Secret, ServiceName};
use std::any::Any;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

/// The process on the other end of the socket.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Peer {
    /// Effective uid, from the kernel (`SO_PEERCRED`).
    pub euid: u32,
    /// Effective gid, from the kernel.
    pub egid: u32,
    /// Process id, from the kernel.
    pub pid: i32,
    /// Real uid. Reported by the client and believed only from a privileged
    /// peer; otherwise equal to `euid`.
    pub ruid: u32,
    pub rgid: u32,
    /// The inode number of the peer's pidfd, where the kernel gives pidfds
    /// one each (pidfs, Linux 6.9). Together with the boot id it names
    /// this process and no later one that gets the same process id.
    pub pidfd_id: Option<u64>,
    /// Is the peer at least as privileged as the daemon?
    privileged: bool,
}

impl Peer {
    /// Build from kernel credentials and the client's own claim.
    ///
    /// A peer is privileged if its effective uid is 0, or the same as the
    /// daemon's (`daemon_euid`). The second case is not a loophole: a
    /// process with the daemon's own uid could read everything the daemon
    /// can and run the same code, so there is nothing to guard from it. It
    /// is what lets an unprivileged daemon serve its own user (the test
    /// suites inside a build sandbox run that way). For the system daemon,
    /// which runs as root, both cases are the same case.
    pub fn new(euid: u32, egid: u32, pid: i32, claimed_ruid: u32, claimed_rgid: u32, daemon_euid: u32) -> Peer {
        let privileged = euid == 0 || euid == daemon_euid;
        if privileged {
            Peer { euid, egid, pid, ruid: claimed_ruid, rgid: claimed_rgid, pidfd_id: None, privileged }
        } else {
            Peer { euid, egid, pid, ruid: euid, rgid: egid, pidfd_id: None, privileged }
        }
    }

    /// Record the peer's pidfd inode number (see [`Peer::pidfd_id`]).
    pub fn with_pidfd_id(mut self, id: Option<u64>) -> Peer {
        self.pidfd_id = id;
        self
    }

    /// At least as privileged as the daemon (for the system daemon: root).
    pub fn is_root(&self) -> bool {
        self.privileged
    }

    /// The capability that privileged transitions require.
    pub fn require_root(&self) -> Option<RootPeer> {
        if self.is_root() { Some(RootPeer(())) } else { None }
    }
}

/// Proof that the current peer is privileged: effective uid 0, or the
/// daemon's own uid (see [`Peer::new`]).
///
/// The only constructor is [`Peer::require_root`]. Functions that let a
/// transaction skip a step, open a session or change a password take one, so
/// the compiler checks that every such path went through the peer check.
#[derive(Clone, Copy, Debug)]
pub struct RootPeer(());

/// Items an application can read.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Items {
    pub user: Option<String>,
    pub tty: Option<String>,
    pub rhost: Option<String>,
    pub ruser: Option<String>,
    pub user_prompt: Option<String>,
    pub xdisplay: Option<String>,
    pub authtok_type: Option<String>,
    pub xauth: Option<(Vec<u8>, Vec<u8>)>,
}

/// `struct _pam_former_state`.
#[derive(Default)]
pub(crate) struct Former {
    pub choice: Option<Op>,
    pub suspended: Option<Suspended>,
    pub update: bool,
    pub fail_user: Option<PamCode>,
    pub want_user: bool,
    pub prompt: Option<String>,
}

struct Loaded {
    cfg: Arc<ServiceConfig>,
    cached_conf: [Vec<i32>; 4],
    cached_other: [Vec<i32>; 4],
}

/// What one stack call produced besides its return code.
#[derive(Debug, Default)]
pub struct CallExtras {
    /// Failure delay modules requested during the call, if any.
    pub delay: Option<u32>,
    /// Changes the client should make to its own process.
    pub effects: Vec<Effect>,
    /// The modules whose success the result rests on, in stack order
    /// (libpam's `grantor` marks), if the call succeeded.
    pub grantors: Vec<String>,
}

pub struct TxCore {
    pub(crate) host: Arc<Host>,
    pub(crate) peer: Peer,
    pub(crate) service: ServiceName,
    confdir: Option<PathBuf>,
    pub(crate) items: Items,
    pub(crate) env: PamEnv,
    pub(crate) authtok: Option<Secret>,
    pub(crate) oldauthtok: Option<Secret>,
    pub(crate) data: BTreeMap<String, Box<dyn Any + Send>>,
    /// What to do with a `data` entry when the transaction ends
    /// (`pam_set_data`'s cleanup argument).
    pub(crate) cleanups: BTreeMap<String, Cleanup>,
    loaded: Option<Loaded>,
    pub(crate) former: Former,
    delay: FailDelay,
    pub(crate) effects: Vec<Effect>,
    pub(crate) authtok_verified: bool,
    /// The helper running this transaction's C modules, once one is needed.
    pub(crate) hosted: Option<crate::hosted::HostProc>,
    /// What the C modules in the loaded configuration need.
    pub(crate) hosted_needs: crate::sandbox::Needs,
    /// What the application passed to `pam_end`.
    end_status: u32,
    /// `pam_modutil_getlogin`'s answer, kept from the first time a module
    /// got one (Linux-PAM keeps it in the handle's data).
    pub(crate) login_name: Option<String>,
    /// A privileged peer started or has used this transaction. From then on
    /// an unprivileged peer that holds the handle (a child that dropped its
    /// rights) works on the transaction as it was left: what it says about
    /// service, user, items and environment is not taken over, because
    /// stacks run with the daemon's rights, not with the child's.
    pub(crate) privileged_use: bool,
    /// An unprivileged peer is closing a session that a privileged peer
    /// opened (`Tx<InSession>::close_session`).
    pub(crate) inherited: bool,
    /// Entries of the stack that ran last which libpam would mark as
    /// grantors, and their module names in stack order.
    granted: std::collections::BTreeSet<usize>,
    grantors: Vec<String>,
}

/// A module's cleanup for one of its data entries, called when the
/// application ends the transaction.
pub type Cleanup = fn(&(dyn Any + Send), &EndCtx<'_>);

/// What a cleanup can see and do: `pam_end`'s status, the items, and the
/// log. No module is running then, so lines carry Linux-PAM's `PAM`
/// prefix ("PAM 2 more authentication failures; ...").
pub struct EndCtx<'a> {
    pub status: u32,
    pub service: &'a str,
    pub items: &'a Items,
    sink: std::cell::RefCell<&'a mut dyn FnMut(Prio, &str)>,
}

impl EndCtx<'_> {
    /// `PAM_DATA_SILENT`: the application asked for a quiet end (a child
    /// process dropping its copy of the handle).
    pub fn silent(&self) -> bool {
        self.status & oxipam_proto::consts::PAM_DATA_SILENT != 0
    }

    /// `pam_syslog` with no module running.
    pub fn log(&self, prio: Prio, msg: &str) {
        (*self.sink.borrow_mut())(prio, &format!("PAM {msg}"));
    }
}

const INCOMPLETE: i32 = PamCode::Incomplete as i32;

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

impl TxCore {
    /// `pam_start`: create the transaction and load its configuration.
    pub(crate) fn start(
        host: Arc<Host>,
        peer: Peer,
        service: ServiceName,
        user: Option<String>,
        confdir: Option<PathBuf>,
        lines: &mut Vec<(Prio, String)>,
    ) -> Result<TxCore, PamCode> {
        let mut tx = TxCore {
            host,
            peer,
            service,
            confdir,
            items: Items { user, ..Items::default() },
            env: PamEnv::new(),
            authtok: None,
            oldauthtok: None,
            data: BTreeMap::new(),
            loaded: None,
            former: Former::default(),
            delay: FailDelay::default(),
            effects: Vec::new(),
            authtok_verified: false,
            cleanups: BTreeMap::new(),
            hosted: None,
            hosted_needs: Default::default(),
            end_status: 0,
            login_name: None,
            inherited: false,
            privileged_use: peer.is_root(),
            granted: Default::default(),
            grantors: Vec::new(),
        };
        // What libpam itself logs while reading the configuration goes to
        // the caller of `start`, which knows whom to tell.
        let collected = crate::log::MemLogger::default();
        let loaded = tx.load_handlers(&collected);
        lines.append(&mut collected.take());
        if loaded.is_err() {
            lines.push((Prio::Err, "pam_start: failed to initialize handlers".to_owned()));
            return Err(PamCode::Abort);
        }
        Ok(tx)
    }

    fn conf_dirs(&self) -> ConfDirs {
        let mut dirs = self.host.conf.clone();
        if self.confdir.is_some() {
            dirs.confdir = self.confdir.clone();
        }
        dirs
    }

    /// A line of libpam's own (`pam_syslog` with no module running). With
    /// Linux-PAM it comes from the application, prefixed "PAM"; for a
    /// privileged caller it still does.
    fn say(&self, conv: &mut dyn Conversation, prio: Prio, msg: &str) {
        if !(self.caller_trusted() && conv.log(prio, &format!("PAM {msg}"))) {
            self.host.log.log(prio, msg);
        }
    }

    /// Whether the caller gets what a privileged caller gets from a stack
    /// that runs for it: the modules' log lines to write down and their
    /// changes to apply to itself. True for a privileged peer, and for
    /// one that closes a session it inherited from a privileged peer.
    pub(crate) fn caller_trusted(&self) -> bool {
        self.peer.is_root() || self.inherited
    }

    fn load_handlers(&mut self, log: &dyn crate::log::Logger) -> Result<(), PamCode> {
        let dirs = self.conf_dirs();
        let cfg = config::load(self.service.as_str(), &dirs, &self.host.modules, log)?;
        let blank = |chains: &[config::Chain; 4]| {
            [0, 1, 2, 3].map(|i| vec![INVALID_RETVAL; chains[i].entries.len()])
        };
        self.hosted_needs = crate::sandbox::Needs::of_service(&cfg, dirs.flavor);
        self.loaded = Some(Loaded {
            cached_conf: blank(&cfg.conf),
            cached_other: blank(&cfg.other),
            cfg: Arc::new(cfg),
        });
        Ok(())
    }

    pub fn peer(&self) -> &Peer {
        &self.peer
    }

    /// Requests on one transaction can come from different connections
    /// (after a fork). Policy always looks at the peer of the request.
    pub fn set_peer(&mut self, peer: Peer) {
        self.peer = peer;
    }

    pub fn service(&self) -> &ServiceName {
        &self.service
    }

    pub fn items(&self) -> &Items {
        &self.items
    }

    pub fn env(&self) -> &PamEnv {
        &self.env
    }

    pub(crate) fn fail_delay(&mut self, usec: u32) {
        self.delay.request(usec);
    }

    /// `_pam_sanitize`: forget the authentication tokens.
    fn sanitize(&mut self) {
        self.authtok = None;
        self.oldauthtok = None;
    }

    /// Take over what the client says the application-visible state is.
    ///
    /// This is `pam_set_item` and `pam_putenv` done in bulk. A changed
    /// service makes the configuration reload on the next call, as
    /// `pam_set_item(PAM_SERVICE)` does.
    ///
    /// `settled`: the transaction is past `Fresh`. Who may change what is
    /// modelled in Lean (`Policy.adopt`):
    /// - a privileged peer, anything at any time;
    /// - an unprivileged peer on a transaction that a privileged one has
    ///   used, nothing: the state it sends is ignored;
    /// - an unprivileged peer on its own transaction, anything until it is
    ///   authenticated, and then no longer the service or the user, since
    ///   the authentication was for those.
    pub(crate) fn apply_client_state(&mut self, st: &wire::State, settled: bool) -> Result<(), PamCode> {
        if self.peer.is_root() {
            self.privileged_use = true;
        } else if self.privileged_use {
            return Ok(());
        }
        let service = ServiceName::normalise(&st.service).map_err(|_| PamCode::BadItem)?;
        if settled && !self.peer.is_root() && (service != self.service || st.user.as_deref().map(lossy) != self.items.user) {
            self.host.log.log(
                Prio::Notice,
                &format!("uid {} tried to change service or user after authenticating; refused", self.peer.euid),
            );
            return Err(PamCode::PermDenied);
        }
        if service != self.service {
            self.service = service;
            self.loaded = None;
        }
        let s = |o: &Option<Vec<u8>>| o.as_deref().map(lossy);
        let new = Items {
            user: s(&st.user),
            tty: s(&st.tty),
            rhost: s(&st.rhost),
            ruser: s(&st.ruser),
            user_prompt: s(&st.user_prompt),
            xdisplay: s(&st.xdisplay),
            authtok_type: s(&st.authtok_type),
            xauth: st.xauth.clone(),
        };
        if new.user != self.items.user || new.user_prompt != self.items.user_prompt {
            self.former.fail_user = None;
        }
        self.items = new;
        self.env = PamEnv::from_list(st.env.clone());
        Ok(())
    }

    /// `pam_modutil_getlogin` without keeping the answer.
    pub(crate) fn peek_login_name(&self) -> Option<String> {
        self.login_name.clone().or_else(|| crate::login::getlogin(&self.host.paths, self.peer.pid))
    }

    /// Take over what a hosted module left behind: items, tokens and
    /// environment. The service name is not the module's to change.
    pub(crate) fn import_hosted(&mut self, st: oxipam_proto::hostwire::HostState) {
        let s = |o: &Option<Vec<u8>>| o.as_deref().map(lossy);
        let state = st.state;
        let new = Items {
            user: s(&state.user),
            tty: s(&state.tty),
            rhost: s(&state.rhost),
            ruser: s(&state.ruser),
            user_prompt: s(&state.user_prompt),
            xdisplay: s(&state.xdisplay),
            authtok_type: s(&state.authtok_type),
            xauth: state.xauth,
        };
        self.former.fail_user = st.fail_user.and_then(|c| PamCode::from_i32(c as i32));
        // Set only if a module asked for it.
        if self.login_name.is_none() {
            self.login_name = st.login.as_deref().map(lossy);
        }
        self.items = new;
        self.env = PamEnv::from_list(state.env);
        self.authtok = st.authtok;
        self.oldauthtok = st.oldauthtok;
    }

    /// `pam_end` from one of the processes that hold the transaction:
    /// run the modules' cleanups with `status`. Whatever they log goes to
    /// `log`, already in its final form.
    ///
    /// `last`: no other process holds the transaction, so the helper with
    /// the C modules ends too. Otherwise it lives on and ends, with this
    /// status, when the transaction is dropped.
    pub fn end(&mut self, status: u32, last: bool, log: &mut dyn FnMut(Prio, &str)) {
        self.end_status = status;
        {
            let cx = EndCtx { status, service: self.service.as_str(), items: &self.items, sink: std::cell::RefCell::new(&mut *log) };
            for (name, cleanup) in &self.cleanups {
                if let Some(value) = self.data.get(name) {
                    cleanup(&**value, &cx);
                }
            }
        }
        if last {
            self.cleanups.clear();
            self.data.clear();
            if let Some(proc) = self.hosted.take() {
                proc.end(status, log);
            }
        }
    }

    /// The application-visible state, for the client.
    pub fn export_state(&self) -> wire::State {
        let b = |o: &Option<String>| o.as_ref().map(|s| s.as_bytes().to_vec());
        wire::State {
            service: self.service.as_str().as_bytes().to_vec(),
            user: b(&self.items.user),
            tty: b(&self.items.tty),
            rhost: b(&self.items.rhost),
            ruser: b(&self.items.ruser),
            user_prompt: b(&self.items.user_prompt),
            xdisplay: b(&self.items.xdisplay),
            authtok_type: b(&self.items.authtok_type),
            xauth: self.items.xauth.clone(),
            env: self.env.list().to_vec(),
        }
    }

    /// Delay and effects of the call that just finished. Effects asked for
    /// on behalf of a non-root peer are discarded here, in one place.
    pub fn take_extras(&mut self) -> CallExtras {
        let effects = std::mem::take(&mut self.effects);
        CallExtras {
            delay: self.delay.take_request(),
            effects: if self.caller_trusted() { effects } else { Vec::new() },
            grantors: std::mem::take(&mut self.grantors),
        }
    }

    /// `_pam_dispatch`.
    fn dispatch(&mut self, op: Op, flags: u32, conv: &mut dyn Conversation) -> i32 {
        if self.loaded.is_none() {
            let collected = crate::log::MemLogger::default();
            let loaded = self.load_handlers(&collected);
            for (prio, line) in collected.take() {
                self.say(conv, prio, &line);
            }
            if let Err(code) = loaded {
                self.say(conv, Prio::Err, "unable to dispatch function");
                return code.as_i32();
            }
        }

        let (ty, frozen) = match op {
            Op::Authenticate => (ModType::Auth, Frozen::PleaseFreeze),
            Op::Setcred => (ModType::Auth, Frozen::MayBeFrozen),
            Op::AcctMgmt => (ModType::Account, Frozen::PleaseFreeze),
            Op::OpenSession => (ModType::Session, Frozen::PleaseFreeze),
            Op::CloseSession => (ModType::Session, Frozen::MayBeFrozen),
            Op::Chauthtok => (ModType::Password, Frozen::PleaseFreeze),
        };

        // Did a module return PAM_INCOMPLETE last time?
        let resumed = match self.former.choice {
            Some(prev) if prev != op => {
                self.say(conv, Prio::Err, &format!("application failed to re-exec stack [{}:{}]", prev as u8, op as u8));
                return PamCode::Abort.as_i32();
            }
            Some(_) => self.former.suspended.take(),
            None => None,
        };

        // Take the loaded state out so modules can borrow `self` mutably.
        let Some(mut loaded) = self.loaded.take() else { return PamCode::Abort.as_i32() };
        let cfg = Arc::clone(&loaded.cfg);
        let (chain, from_other) = cfg.chain(ty);
        let cached = if from_other { &mut loaded.cached_other[ty as usize] } else { &mut loaded.cached_conf[ty as usize] };

        let outcome = if chain.entries.is_empty() {
            self.say(conv, Prio::Err, &format!("no modules loaded for `{}' service", self.service));
            Outcome::Finished(PamCode::MUST_FAIL.as_i32())
        } else {
            let entries = chain.eval_entries();
            let quirks = self.host.conf.flavor.quirks();
            // Only walks from the start are logged for the model: a resumed
            // one depends on saved state the case format does not carry.
            let sink = if resumed.is_none() { self.host.eval_log.clone() } else { None };
            let cached_before = sink.as_ref().map(|_| cached.to_vec());
            let mut trace: Vec<crate::model::TraceEntry> = Vec::new();
            // Jumps past the end of the stack, noticed by the walk and not
            // yet logged. The walk reports them between two modules; the
            // line is written before the next module runs, so that lines
            // keep their order.
            let bad_jumps = std::cell::Cell::new(0u32);
            // `_pam_clear_grantors`: a walk from the start forgets the
            // marks of the one before; a resumed walk keeps its own.
            let mut granted = if resumed.is_none() { Default::default() } else { std::mem::take(&mut self.granted) };
            let outcome = eval::dispatch_granting(&entries, quirks, frozen, cached, resumed, &mut |i| {
                for _ in 0..bad_jumps.take() {
                    self.say(conv, Prio::Err, "bad jump in stack");
                }
                let entry = &chain.entries[i];
                match &entry.module {
                    None => PamCode::ModuleUnknown.as_i32(),
                    Some(m) => {
                        let mut cx = Ctx { tx: self, conv: std::cell::RefCell::new(&mut *conv), mod_name: &entry.mod_name, op, args: &entry.args };
                        if let Some(raw) = m.raw_call(&mut cx, op, flags, &entry.args) {
                            return raw;
                        }
                        let code = match op {
                            Op::Authenticate => m.authenticate(&mut cx, flags, &entry.args),
                            Op::Setcred => m.setcred(&mut cx, flags, &entry.args),
                            Op::AcctMgmt => m.acct_mgmt(&mut cx, flags, &entry.args),
                            Op::OpenSession => m.open_session(&mut cx, flags, &entry.args),
                            Op::CloseSession => m.close_session(&mut cx, flags, &entry.args),
                            Op::Chauthtok => m.chauthtok(&mut cx, flags, &entry.args),
                        };
                        code.as_i32()
                    }
                }
            }, &mut |i, raw, action| {
                if let crate::action::Action::Jump(count) = action {
                    if eval::jump_overruns(&entries, i, count.get()) {
                        bad_jumps.set(bad_jumps.get() + 1);
                    }
                }
                trace.push((i, raw, action));
            }, &mut |i| {
                granted.insert(i);
            });
            for _ in 0..bad_jumps.take() {
                self.say(conv, Prio::Err, "bad jump in stack");
            }
            // `_pam_list_grantors`: only a success has any.
            self.grantors = match outcome {
                Outcome::Finished(0) => granted.iter().map(|&i| chain.entries[i].mod_name.clone()).collect(),
                _ => Vec::new(),
            };
            self.granted = granted;
            if let (Some(sink), Some(before)) = (sink, cached_before) {
                let case = crate::model::Case::from_observed(&entries, quirks, frozen, &before, &outcome, &trace);
                sink(&format!("{}\t{}", case.format(), crate::model::render(&outcome, &trace, cached)));
            }
            outcome
        };
        self.loaded = Some(loaded);

        match outcome {
            Outcome::Finished(status) => {
                self.former.choice = None;
                status
            }
            Outcome::Incomplete(s) => {
                self.former.choice = Some(op);
                self.former.suspended = Some(s);
                INCOMPLETE
            }
        }
    }

    /// `pam_authenticate`.
    pub(crate) fn authenticate(&mut self, flags: u32, conv: &mut dyn Conversation) -> i32 {
        if self.former.choice.is_none() {
            self.sanitize();
        }
        let retval = self.dispatch(Op::Authenticate, flags, conv);
        if retval != INCOMPLETE {
            self.sanitize();
        }
        retval
    }

    /// `pam_setcred`.
    pub(crate) fn setcred(&mut self, flags: u32, conv: &mut dyn Conversation) -> i32 {
        let flags = if flags == 0 { PAM_ESTABLISH_CRED } else { flags };
        self.dispatch(Op::Setcred, flags, conv)
    }

    /// `pam_acct_mgmt`.
    pub(crate) fn acct_mgmt(&mut self, flags: u32, conv: &mut dyn Conversation) -> i32 {
        self.dispatch(Op::AcctMgmt, flags, conv)
    }

    /// `pam_open_session`.
    pub(crate) fn open_session(&mut self, flags: u32, conv: &mut dyn Conversation) -> i32 {
        self.dispatch(Op::OpenSession, flags, conv)
    }

    /// `pam_close_session`.
    pub(crate) fn close_session(&mut self, flags: u32, conv: &mut dyn Conversation) -> i32 {
        self.dispatch(Op::CloseSession, flags, conv)
    }

    /// `pam_chauthtok`: a preliminary pass, then the update pass.
    pub(crate) fn chauthtok(&mut self, flags: u32, conv: &mut dyn Conversation) -> i32 {
        if flags & (PAM_PRELIM_CHECK | PAM_UPDATE_AUTHTOK) != 0 {
            self.say(conv, Prio::Err, "PAM_PRELIM_CHECK or PAM_UPDATE_AUTHTOK set by application");
            return PamCode::SystemErr.as_i32();
        }
        if self.former.choice.is_none() {
            self.sanitize();
            self.former.update = false;
        }
        let mut retval = PamCode::Success.as_i32();
        if !self.former.update {
            retval = self.dispatch(Op::Chauthtok, flags | PAM_PRELIM_CHECK, conv);
        }
        if retval == PamCode::Success.as_i32() {
            self.former.update = true;
            retval = self.dispatch(Op::Chauthtok, flags | PAM_UPDATE_AUTHTOK, conv);
        }
        if retval != INCOMPLETE {
            self.sanitize();
            self.former.update = false;
        }
        retval
    }
}

impl Drop for TxCore {
    fn drop(&mut self) {
        if let Some(proc) = self.hosted.take() {
            let log = Arc::clone(&self.host.log);
            proc.end(self.end_status, &mut |prio, line| log.log(prio, line));
        }
    }
}
