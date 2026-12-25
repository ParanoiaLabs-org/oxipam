//! A PAM client whose call order is checked by the compiler.
//!
//! ```no_run
//! use oxipam_client::typed::{Pam, Prompt};
//! # fn demo(mut prompt: impl Prompt) -> Result<(), Box<dyn std::error::Error>> {
//! let pam = Pam::start("myservice", Some("alice"))?;
//! let pam = pam.authenticate(&mut prompt).map_err(|f| f.error)?;
//! let pam = pam.acct_mgmt(&mut prompt).map_err(|f| f.error)?;
//! // `open_session` exists only on an authorized transaction:
//! let session = pam.open_session(&mut prompt).map_err(|f| f.error)?;
//! let _env = session.env();
//! session.close(&mut prompt);
//! # Ok(()) }
//! ```
//!
//! `Pam::start(..).open_session(..)` does not compile: there is no such
//! method on `Pam<Unauthenticated>`. A new program that uses this crate
//! instead of libpam has no C in its authentication path at all.

use crate::conn::{CallResult, Connection, Converse, Error, Trust, socket_path};
use oxipam_proto::consts::*;
use oxipam_proto::wire::{ConvMsg, Effect, State};
use oxipam_proto::{Op, PamCode, Secret};
use std::marker::PhantomData;
use std::path::Path;

/// Asks the person at the keyboard. Implemented by the application.
pub trait Prompt {
    /// Ask for a line of input; `echo` is false for passwords.
    fn ask(&mut self, prompt: &str, echo: bool) -> Option<Secret>;
    /// Show an informational or error message.
    fn show(&mut self, text: &str, is_error: bool);
    /// A log line from a module (syslog level, text), for the application
    /// to put in its own log. Only privileged callers receive any. The
    /// default drops it.
    fn log(&mut self, _level: u8, _line: &str) {}
}

struct PromptConv<'a>(&'a mut dyn Prompt, &'a mut Vec<Effect>);

impl Converse for PromptConv<'_> {
    fn converse(&mut self, msgs: &[ConvMsg]) -> Result<Vec<Option<Secret>>, i32> {
        let mut out = Vec::with_capacity(msgs.len());
        for m in msgs {
            let text = String::from_utf8_lossy(&m.text);
            match m.style {
                PAM_PROMPT_ECHO_OFF => out.push(Some(self.0.ask(&text, false).ok_or(PamCode::ConvErr.as_i32())?)),
                PAM_PROMPT_ECHO_ON => out.push(Some(self.0.ask(&text, true).ok_or(PamCode::ConvErr.as_i32())?)),
                PAM_ERROR_MSG => {
                    self.0.show(&text, true);
                    out.push(None);
                }
                PAM_TEXT_INFO => {
                    self.0.show(&text, false);
                    out.push(None);
                }
                _ => return Err(PamCode::ConvErr.as_i32()),
            }
        }
        Ok(out)
    }

    fn log(&mut self, prio: u8, text: &[u8]) {
        self.0.log(prio, &String::from_utf8_lossy(text));
    }

    /// This crate contains no `unsafe`, so it cannot change the process.
    /// The effects are kept for the application (`take_effects`). A
    /// question changes nothing and cannot wait, so it is answered here.
    fn apply(&mut self, effects: &[Effect]) -> Vec<u32> {
        effects
            .iter()
            .map(|e| match e {
                Effect::RequireAuditd => crate::audit::require_auditd(),
                _ => {
                    self.1.push(e.clone());
                    oxipam_proto::wire::EFFECT_DEFERRED
                }
            })
            .collect()
    }
}

/// Why a step failed.
#[derive(Debug)]
pub enum PamError {
    /// The stack ran and returned this PAM code.
    Code(i32),
    /// The daemon could not be asked.
    Transport(Error),
}

impl std::fmt::Display for PamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PamError::Code(c) => f.write_str(oxipam_proto::code::strerror(*c)),
            PamError::Transport(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for PamError {}

impl From<Error> for PamError {
    fn from(e: Error) -> PamError {
        PamError::Transport(e)
    }
}

/// Nothing verified yet.
#[derive(Debug)]
pub struct Unauthenticated;
/// The authentication stack succeeded.
#[derive(Debug)]
pub struct Authenticated;
/// The account stack succeeded.
#[derive(Debug)]
pub struct Authorized;

/// A transaction in state `S`.
pub struct Pam<S> {
    conn: Connection,
    state: State,
    effects: Vec<Effect>,
    /// An audit record has been written for this transaction.
    audited: bool,
    /// Write audit records (see `without_audit`).
    audit: bool,
    _s: PhantomData<S>,
}

impl<S> std::fmt::Debug for Pam<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pam<{}>", std::any::type_name::<S>().rsplit("::").next().unwrap_or(""))
    }
}

/// A failed step: the transaction (still usable, in the state it fell back
/// to) and the reason.
pub struct Failed<S> {
    pub pam: Pam<S>,
    pub error: PamError,
}

impl<S> std::fmt::Debug for Failed<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Failed({:?})", self.error)
    }
}

impl<S> Pam<S> {
    fn to<T>(self) -> Pam<T> {
        Pam { conn: self.conn, state: self.state, effects: self.effects, audited: self.audited, audit: self.audit, _s: PhantomData }
    }

    fn call(&mut self, op: Op, flags: u32, prompt: &mut dyn Prompt) -> Result<i32, Error> {
        let CallResult { code, state, delay: _, grantors } =
            self.conn.call(op, flags, &self.state, &mut PromptConv(prompt, &mut self.effects))?;
        self.state = state;
        // The audit record libpam writes after every stack function.
        Ok(self.audit(crate::audit::Event::Call { op, flags }, code, &grantors, prompt))
    }

    /// Do not report this transaction to the kernel's audit system. By
    /// default every call is reported, as libpam reports it. For test
    /// suites, which would otherwise fill the audit log of the machine
    /// they run on with logins that never happened.
    pub fn without_audit(mut self) -> Self {
        self.audit = false;
        self
    }

    fn audit(&mut self, event: crate::audit::Event, code: i32, grantors: &[u8], prompt: &mut dyn Prompt) -> i32 {
        if !self.audit {
            return code;
        }
        self.audited = true;
        let subject = crate::audit::Subject {
            user: self.state.user.as_deref(),
            rhost: self.state.rhost.as_deref(),
            tty: self.state.tty.as_deref(),
        };
        // 2: syslog's "critical", the level libpam uses for this.
        crate::audit::record(event, code, grantors, &subject, &mut |line| prompt.log(2, &format!("PAM {line}")))
    }

    /// The user name as the stack left it.
    pub fn user(&self) -> Option<&[u8]> {
        self.state.user.as_deref()
    }

    /// The PAM environment (`NAME=VALUE`).
    pub fn env(&self) -> &[Vec<u8>] {
        &self.state.env
    }

    pub fn set_tty(&mut self, tty: &str) {
        self.state.tty = Some(tty.as_bytes().to_vec());
    }

    pub fn set_rhost(&mut self, rhost: &str) {
        self.state.rhost = Some(rhost.as_bytes().to_vec());
    }

    pub fn set_ruser(&mut self, ruser: &str) {
        self.state.ruser = Some(ruser.as_bytes().to_vec());
    }

    /// Process changes the stack asked for (resource limits, umask, ...).
    /// This crate contains no `unsafe`, so it hands them to the caller
    /// instead of applying them.
    pub fn take_effects(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.effects)
    }

    /// End the transaction. Dropping the value has the same effect.
    pub fn end(mut self) {
        let _ = self.conn.end(0);
    }

    /// End the transaction and hand `prompt` what the modules log on the
    /// way out ("2 more authentication failures").
    pub fn end_with(mut self, prompt: &mut dyn Prompt) {
        let _ = self.conn.end(0);
        for (level, text) in self.conn.take_logs() {
            prompt.log(level, &String::from_utf8_lossy(&text));
        }
    }
}

impl Pam<Unauthenticated> {
    /// Begin a transaction with the system daemon. The socket must be
    /// served by root.
    pub fn start(service: &str, user: Option<&str>) -> Result<Pam<Unauthenticated>, PamError> {
        Self::start_with(&socket_path(), Trust::RootOnly, service, user)
    }

    /// Begin a transaction with a daemon at another socket, which may run
    /// as the calling user. For tests and development.
    pub fn start_at(socket: &Path, service: &str, user: Option<&str>) -> Result<Pam<Unauthenticated>, PamError> {
        Self::start_with(socket, Trust::RootOrSelf, service, user)
    }

    fn start_with(socket: &Path, trust: Trust, service: &str, user: Option<&str>) -> Result<Pam<Unauthenticated>, PamError> {
        let mut conn = Connection::connect(socket, trust)?;
        let (_token, state) = conn.start(service.as_bytes(), user.map(str::as_bytes), None)?;
        Ok(Pam { conn, state, effects: Vec::new(), audited: false, audit: true, _s: PhantomData })
    }

    pub fn authenticate(mut self, prompt: &mut dyn Prompt) -> Result<Pam<Authenticated>, Failed<Unauthenticated>> {
        match self.call(Op::Authenticate, 0, prompt) {
            Ok(0) => Ok(self.to()),
            Ok(code) => Err(Failed { pam: self, error: PamError::Code(code) }),
            Err(e) => Err(Failed { pam: self, error: e.into() }),
        }
    }
}

impl Pam<Authenticated> {
    pub fn acct_mgmt(mut self, prompt: &mut dyn Prompt) -> Result<Pam<Authorized>, Failed<Authenticated>> {
        match self.call(Op::AcctMgmt, 0, prompt) {
            Ok(0) => Ok(self.to()),
            Ok(code) => Err(Failed { pam: self, error: PamError::Code(code) }),
            Err(e) => Err(Failed { pam: self, error: e.into() }),
        }
    }
}

impl Pam<Authorized> {
    /// Establish credentials (`pam_setcred(PAM_ESTABLISH_CRED)`).
    pub fn establish_cred(&mut self, prompt: &mut dyn Prompt) -> Result<(), PamError> {
        match self.call(Op::Setcred, PAM_ESTABLISH_CRED, prompt)? {
            0 => Ok(()),
            code => Err(PamError::Code(code)),
        }
    }

    pub fn open_session(mut self, prompt: &mut dyn Prompt) -> Result<Session, Failed<Authorized>> {
        match self.call(Op::OpenSession, 0, prompt) {
            Ok(0) => Ok(Session { pam: self }),
            Ok(code) => Err(Failed { pam: self, error: PamError::Code(code) }),
            Err(e) => Err(Failed { pam: self, error: e.into() }),
        }
    }
}

/// An open session. Close it with [`Session::close`]; the daemon also
/// tears the transaction down if the connection goes away.
#[derive(Debug)]
pub struct Session {
    pam: Pam<Authorized>,
}

impl Session {
    pub fn env(&self) -> &[Vec<u8>] {
        self.pam.env()
    }

    pub fn take_effects(&mut self) -> Vec<Effect> {
        self.pam.take_effects()
    }

    /// `pam_close_session`. The session is over whatever the stack says;
    /// the code is returned for logging.
    pub fn close(mut self, prompt: &mut dyn Prompt) -> (Pam<Authorized>, Result<i32, PamError>) {
        let r = self.pam.call(Op::CloseSession, 0, prompt).map_err(PamError::from);
        (self.pam, r)
    }
}
