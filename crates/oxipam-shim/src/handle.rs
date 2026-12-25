//! `pam_handle_t` as the shim keeps it: a connection to the daemon and a
//! local copy of what the application may read back.

use crate::ffi::{ConvFn, pam_conv, pam_message, pam_response, pam_xauth_data};
use libc::{c_char, c_int, c_void};
use oxipam_client::{Connection, Converse, Error, Trust, socket_override, socket_path};
use oxipam_proto::consts::*;
use oxipam_proto::delay::{FailDelay, compute_delay};
use oxipam_proto::env::PamEnv;
use oxipam_proto::wire::{ConvMsg, State, TOKEN_LEN};
use oxipam_proto::{Op, PamCode, Secret};
use std::io;
use std::ffi::{CStr, CString};
use std::ptr;
use zeroize::Zeroize;

pub const MAGIC: u64 = 0x6f78_6970_616d_2131; // "oxipam!1"

/// The string items an application can set and read.
#[derive(Default)]
pub struct Items {
    pub service: Option<CString>,
    pub user: Option<CString>,
    pub tty: Option<CString>,
    pub rhost: Option<CString>,
    pub ruser: Option<CString>,
    pub user_prompt: Option<CString>,
    pub xdisplay: Option<CString>,
    pub authtok_type: Option<CString>,
}

/// The environment, held so that pointers returned by `pam_getenv` stay
/// valid until that variable changes.
#[derive(Default)]
pub struct EnvStore {
    logic: PamEnv,
    strings: Vec<CString>,
}

impl EnvStore {
    fn rebuild(&mut self) {
        let mut old = std::mem::take(&mut self.strings);
        self.strings = self
            .logic
            .list()
            .iter()
            .map(|e| match old.iter().position(|c| c.as_bytes() == e.as_slice()) {
                Some(i) => old.swap_remove(i),
                // Entries never contain NUL (PamEnv filters them).
                None => CString::new(e.clone()).unwrap_or_default(),
            })
            .collect();
        for mut dropped in old.into_iter().map(CString::into_bytes) {
            dropped.zeroize();
        }
    }

    pub fn put(&mut self, name_value: &[u8]) -> PamCode {
        let r = self.logic.put(name_value);
        self.rebuild();
        r
    }

    pub fn get(&self, name: &[u8]) -> *const c_char {
        for s in &self.strings {
            let b = s.as_bytes();
            if b.len() > name.len() && b.starts_with(name) && b[name.len()] == b'=' {
                // Pointer to the value inside the stored string. The C code
                // searches from the end; names are unique so order is moot.
                return unsafe { s.as_ptr().add(name.len() + 1) };
            }
        }
        ptr::null()
    }

    pub fn list(&self) -> &[CString] {
        &self.strings
    }

    pub fn replace_all(&mut self, list: Vec<Vec<u8>>) {
        self.logic = PamEnv::from_list(list);
        self.rebuild();
    }

    pub fn wire(&self) -> Vec<Vec<u8>> {
        self.logic.list().to_vec()
    }
}

pub struct Handle {
    pub magic: u64,
    pub conn: Option<Connection>,
    /// Process that owns `conn`. A forked child must not share it.
    pub conn_pid: libc::pid_t,
    pub token: [u8; TOKEN_LEN],
    pub trust: Trust,
    pub socket: std::path::PathBuf,
    pub conv: pam_conv,
    pub items: Items,
    pub xauth: pam_xauth_data,
    xauth_name: Option<CString>,
    xauth_data: Vec<u8>,
    pub env: EnvStore,
    pub delay: FailDelay,
    pub delay_fn: *const c_void,
    pub delay_begin: u32,
    /// True while one of the six stack calls is running; the C library
    /// refuses re-entry (`__PAM_FROM_MODULE`).
    pub in_call: bool,
    /// Descriptors held for the session's lifetime (effects).
    pub held_fds: Vec<std::os::fd::OwnedFd>,
    /// The session keyring made for this handle (effects).
    pub keyring: crate::effects::Keyring,
    /// Buffers handed out by `pam_modutil_get*`, freed at `pam_end`.
    /// Stored as `u64` so the structs placed in them are aligned.
    pub scratch64: Vec<Box<[u64]>>,
    /// Set when this handle belongs to a module host rather than to an
    /// application: the module-side API is then live (see `host.rs`).
    pub host: Option<Box<crate::host::HostSide>>,
    /// The code `pam_get_user` last failed with (0: none). It is repeated
    /// without asking again until the user or the prompt is set.
    pub fail_user: c_int,
    /// The connection leads to an engine this process started for itself.
    pub private: bool,
    /// The directory given to `pam_start_confdir`, to start over with.
    pub confdir: Option<Vec<u8>>,
    /// The daemon no longer knows this transaction (it was restarted, or
    /// the connection broke in the middle of a call).
    pub lost: bool,
    /// An audit record has been written for this handle
    /// (`PAMAUDIT_LOGGED`).
    pub audited: bool,
}

pub(crate) fn cstring(bytes: &[u8]) -> CString {
    // Strings from the daemon never contain NUL; cut defensively if one did.
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    CString::new(&bytes[..end]).unwrap_or_default()
}

fn sync_item(slot: &mut Option<CString>, new: Option<&Vec<u8>>) {
    let same = match (&*slot, new) {
        (Some(old), Some(n)) => old.as_bytes() == n.as_slice(),
        (None, None) => true,
        _ => false,
    };
    if !same {
        // Keep the pointer stable when the value did not change; replace
        // only on a real change, like TRY_SET.
        *slot = new.map(|n| cstring(n));
    }
}

/// Is this process running with privileges its invoker does not have?
/// Then the environment is hostile and must not choose the daemon.
pub fn secure_execution() -> bool {
    // SAFETY: getauxval has no preconditions.
    unsafe { libc::getauxval(libc::AT_SECURE) != 0 }
}

/// Write the log lines the engine sent outside a call to the system log,
/// as libpam would have written them from here.
pub(crate) fn write_down(conn: &mut oxipam_client::conn::Connection) {
    for (prio, text) in conn.take_logs() {
        crate::log_at(libc::c_int::from(prio & 7), &String::from_utf8_lossy(&text));
    }
}

/// Take the inherited stream for this process alone. The process that
/// connected may have left several children behind, and two of them on one
/// stream would read each other's answers.
///
/// A socket can be bound once, whoever holds it, so binding ours (to a
/// name nobody uses) is a test-and-set on the stream itself. The losers
/// connect anew.
///
/// The name says who we are, in the way syslog(3) would sign our lines. It
/// stays with the socket when we are killed, so the daemon can still sign
/// what it logs for us (see `Caller` there).
fn claim(conn: &Connection) -> bool {
    unsafe extern "C" {
        static program_invocation_short_name: *const c_char;
    }
    // SAFETY: glibc sets it before main and never to null; programs that
    // change it (systemd does) point it at another C string.
    let me = unsafe { CStr::from_ptr(program_invocation_short_name) }.to_bytes();
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let mut name = format!("oxipam-heir {} {nanos:x} ", std::process::id()).into_bytes();
    name.extend_from_slice(&me[..me.len().min(40)]);
    conn.bind_once(&name)
}

/// Whether process `pid` has exited (a zombie counts), and this process may
/// write on its stream.
///
/// Not when our real and effective ids differ: the daemon goes by the real
/// uid of a process that did not connect itself, and a setuid program
/// would lose its rights. It connects anew instead.
fn parent_gone(pid: libc::pid_t) -> bool {
    // SAFETY: these calls have no preconditions.
    if unsafe { libc::getuid() != libc::geteuid() } {
        return false;
    }
    // SAFETY: pidfd_open takes two integers.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as c_int;
    if fd < 0 {
        return io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    }
    let mut poll = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd; `fd` is ours to close.
    unsafe {
        let n = libc::poll(&mut poll, 1, 0);
        libc::close(fd);
        n == 1 && poll.revents & libc::POLLIN != 0
    }
}

impl Handle {
    pub fn new(conv: pam_conv) -> Handle {
        let (socket, trust) = if secure_execution() {
            (socket_path(), Trust::RootOnly)
        } else {
            match socket_override() {
                Some(p) => (p, Trust::RootOrSelf),
                None => (socket_path(), Trust::RootOnly),
            }
        };
        Handle {
            magic: MAGIC,
            conn: None,
            conn_pid: 0,
            token: [0; TOKEN_LEN],
            trust,
            socket,
            conv,
            items: Items::default(),
            xauth: pam_xauth_data { namelen: 0, name: ptr::null_mut(), datalen: 0, data: ptr::null_mut() },
            xauth_name: None,
            xauth_data: Vec::new(),
            env: EnvStore::default(),
            delay: FailDelay::default(),
            delay_fn: ptr::null(),
            delay_begin: 0,
            in_call: false,
            held_fds: Vec::new(),
            keyring: Default::default(),
            scratch64: Vec::new(),
            host: None,
            fail_user: 0,
            private: false,
            confdir: None,
            lost: false,
            audited: false,
        }
    }

    pub fn connect(&mut self) -> Result<(), Error> {
        let conn = match Connection::connect(&self.socket, self.trust) {
            Ok(c) => c,
            Err(Error::Io(e)) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {
                // Nobody is listening. A root caller starts an engine of
                // its own (see private.rs); anyone else fails closed.
                let Some((program, trust)) = self.private_engine() else { return Err(Error::Io(e)) };
                crate::log_err(&format!("oxipam daemon not reachable ({e}); starting a private engine"));
                let stream = crate::private::spawn(&program).map_err(Error::Io)?;
                let c = Connection::adopt(stream, trust)?;
                self.private = true;
                c
            }
            Err(e) => return Err(e),
        };
        self.conn = Some(conn);
        // SAFETY: getpid has no preconditions.
        self.conn_pid = unsafe { libc::getpid() };
        Ok(())
    }

    /// Which engine this process may start for itself, if any.
    fn private_engine(&self) -> Option<(String, Trust)> {
        if !secure_execution() {
            if let Some(p) = crate::private::program_override() {
                return Some((p, Trust::RootOrSelf));
            }
        }
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        (root && self.trust == Trust::RootOnly).then(|| (crate::private::program().to_owned(), Trust::RootOnly))
    }

    /// The connection for this process. After a fork the child gets its own
    /// and joins the transaction with the token.
    pub fn conn(&mut self) -> Result<&mut Connection, Error> {
        // SAFETY: getpid has no preconditions.
        let me = unsafe { libc::getpid() };
        if self.conn.as_ref().is_some_and(|c| !c.intact()) {
            // The application closed our descriptor, and the number may by
            // now be one of its own files. Never write to it, never close
            // it; rejoin the transaction on a new connection. The daemon
            // keeps a transaction for a moment after its last connection
            // is lost for exactly this case.
            if let Some(c) = self.conn.take() {
                c.abandon();
            }
            if self.private {
                return Err(Error::Protocol("the connection to the private engine was closed by the application"));
            }
            let mut c = Connection::connect(&self.socket, self.trust)?;
            c.attach(&self.token)?;
            self.conn = Some(c);
            self.conn_pid = me;
        }
        // A private engine has no socket to connect to again; a forked
        // child keeps using the stream it inherited.
        if self.conn_pid != me && !self.private && self.conn.as_ref().is_some_and(|c| parent_gone(self.conn_pid) && claim(c)) {
            // The process that connected is gone, and of its children this
            // one is first to claim the stream. Going on with it saves three round trips, which
            // matters: systemd kills what is left of a user's service
            // manager moments after telling the child to close the session.
            // The daemon sees who writes and judges this process by its
            // own rights.
            self.conn_pid = me;
        }
        if self.conn.is_some() && self.conn_pid != me && !self.private {
            // Join first, let go of the inherited stream second. The
            // daemon ends a transaction when its last connection closes,
            // and the inherited descriptor may be the last one: systemd
            // forks a child that closes the session long after the parent
            // has exec'ed away.
            let mut c = Connection::connect(&self.socket, self.trust)?;
            c.attach(&self.token)?;
            // The parent's stream is dropped here, with nothing sent on it.
            self.conn = Some(c);
            self.conn_pid = me;
        }
        self.conn.as_mut().ok_or(Error::Protocol("handle has no connection"))
    }

    /// A connection on which this transaction exists, starting the
    /// transaction over if the daemon has lost it.
    ///
    /// Everything an application can see of a transaction (items,
    /// environment) lives in this handle and travels with every call, so a
    /// transaction started over looks the same from outside. What does
    /// not survive is the daemon's memory of it: that authentication
    /// succeeded, and data modules kept. A privileged caller may open or
    /// close a session regardless, as it may with Linux-PAM; anyone else
    /// has to authenticate again, and is told so by the usual refusal.
    fn usable_conn(&mut self) -> Result<&mut Connection, Error> {
        if !self.lost && self.conn().is_ok() {
            return self.conn();
        }
        if let Some(c) = self.conn.take() {
            if c.intact() { drop(c) } else { c.abandon() }
        }
        self.private = false;
        self.connect()?;
        let service = self.items.service.as_ref().map(|c| c.as_bytes().to_vec()).unwrap_or_default();
        let user = self.items.user.as_ref().map(|c| c.as_bytes().to_vec());
        let confdir = self.confdir.clone();
        let conn = self.conn.as_mut().ok_or(Error::Protocol("handle has no connection"))?;
        let (token, _state) = conn.start(&service, user.as_deref(), confdir.as_deref())?;
        self.token = token;
        self.lost = false;
        crate::log_err("the daemon had lost this transaction (restarted?); started it again");
        self.conn()
    }

    /// Tell the engine that this process is done with the transaction.
    pub fn end(&mut self, status: u32) {
        if !self.audited && self.host.is_none() {
            // `_pam_audit_end`: a handle on which no audited stack ever
            // ran. libpam takes it for sshd going through the motions for
            // a user that does not exist, and records that.
            let unknown = PamCode::UserUnknown.as_i32();
            self.audit(oxipam_client::audit::Event::BadIdent, unknown, b"");
        }
        // SAFETY: getpid has no preconditions.
        let me = unsafe { libc::getpid() };
        if self.conn.as_ref().is_some_and(|c| !c.intact()) {
            // Not our descriptor any more (see `conn`): nothing to say,
            // nothing to close.
            if let Some(c) = self.conn.take() {
                c.abandon();
            }
            if self.private {
                return;
            }
        }
        if self.private && self.conn_pid != me {
            // The stream to a private engine is shared with the process
            // that started it; "end" on it would end the transaction for
            // that process too (login's child drops its handle while the
            // parent keeps the session). Closing this copy is enough: the
            // engine ends the transaction when the last copy is closed.
            return;
        }
        if self.lost {
            return;
        }
        if let Ok(conn) = self.conn() {
            let _ = conn.end(status);
            write_down(conn);
        }
    }

    pub fn set_xauth(&mut self, name: &[u8], data: &[u8]) {
        self.xauth_data.zeroize();
        self.xauth_name = Some(cstring(name));
        self.xauth_data = data.to_vec();
        self.xauth = pam_xauth_data {
            namelen: name.len() as c_int,
            name: self.xauth_name.as_ref().map_or(ptr::null_mut(), |c| c.as_ptr() as *mut c_char),
            datalen: self.xauth_data.len() as c_int,
            data: self.xauth_data.as_mut_ptr() as *mut c_char,
        };
    }

    pub fn clear_xauth(&mut self) {
        self.xauth_data.zeroize();
        self.xauth_data.clear();
        self.xauth_name = None;
        self.xauth = pam_xauth_data { namelen: 0, name: ptr::null_mut(), datalen: 0, data: ptr::null_mut() };
    }

    pub fn wire_state(&self) -> State {
        let b = |o: &Option<CString>| o.as_ref().map(|c| c.as_bytes().to_vec());
        State {
            service: self.items.service.as_ref().map(|c| c.as_bytes().to_vec()).unwrap_or_default(),
            user: b(&self.items.user),
            tty: b(&self.items.tty),
            rhost: b(&self.items.rhost),
            ruser: b(&self.items.ruser),
            user_prompt: b(&self.items.user_prompt),
            xdisplay: b(&self.items.xdisplay),
            authtok_type: b(&self.items.authtok_type),
            xauth: self
                .xauth_name
                .as_ref()
                .map(|n| (n.as_bytes().to_vec(), self.xauth_data.clone())),
            env: self.env.wire(),
        }
    }

    pub fn absorb_state(&mut self, st: State) {
        let b = |o: &Option<CString>| o.as_ref().map(|c| c.as_bytes().to_vec());
        if b(&self.items.user) != st.user || b(&self.items.user_prompt) != st.user_prompt {
            self.fail_user = 0;
        }
        let service = Some(st.service);
        sync_item(&mut self.items.service, service.as_ref());
        sync_item(&mut self.items.user, st.user.as_ref());
        sync_item(&mut self.items.tty, st.tty.as_ref());
        sync_item(&mut self.items.rhost, st.rhost.as_ref());
        sync_item(&mut self.items.ruser, st.ruser.as_ref());
        sync_item(&mut self.items.user_prompt, st.user_prompt.as_ref());
        sync_item(&mut self.items.xdisplay, st.xdisplay.as_ref());
        sync_item(&mut self.items.authtok_type, st.authtok_type.as_ref());
        match st.xauth {
            Some((n, d)) => {
                let same = self.xauth_name.as_ref().is_some_and(|c| c.as_bytes() == n.as_slice()) && self.xauth_data == d;
                if !same {
                    self.set_xauth(&n, &d);
                }
            }
            None => {
                if self.xauth_name.is_some() {
                    self.clear_xauth();
                }
            }
        }
        self.env.replace_all(st.env);
    }

    /// Run one stack function through the daemon.
    pub fn call(&mut self, op: Op, flags: u32) -> c_int {
        if self.in_call {
            return PamCode::SystemErr.as_i32();
        }
        // Linux-PAM rejects these before doing anything else, including
        // the failure delay.
        if op == Op::Chauthtok && flags & (PAM_PRELIM_CHECK | PAM_UPDATE_AUTHTOK) != 0 {
            crate::log_pam("PAM_PRELIM_CHECK or PAM_UPDATE_AUTHTOK set by application");
            return PamCode::SystemErr.as_i32();
        }
        let state = self.wire_state();
        let conv = self.conv;
        let mut keyring = self.keyring;
        self.in_call = true;
        let mut result = match self.usable_conn() {
            Ok(conn) => conn.call(op, flags, &state, &mut AppLink { conv: AppConv(conv), keyring: &mut keyring }),
            Err(e) => Err(e),
        };
        if matches!(result, Err(Error::NotSent(_))) {
            // The connection had died since the last call and the daemon
            // saw nothing of this one, so asking again repeats nothing.
            self.lost = true;
            result = match self.usable_conn() {
                Ok(conn) => conn.call(op, flags, &state, &mut AppLink { conv: AppConv(conv), keyring: &mut keyring }),
                Err(e) => Err(e),
            };
        }
        if matches!(result, Err(Error::Io(_) | Error::NotSent(_))) {
            // It broke in the middle. What the daemon did of this call is
            // unknown, so it is not repeated; the next call starts over.
            self.lost = true;
        }
        self.in_call = false;
        self.keyring = keyring;
        let code = match result {
            Ok(r) => {
                self.absorb_state(r.state);
                if let Some(usec) = r.delay {
                    self.delay.request(usec);
                }
                // `_pam_auditlog`, at the end of `_pam_dispatch`.
                self.audit(oxipam_client::audit::Event::Call { op, flags }, r.code, &r.grantors)
            }
            Err(e) => {
                crate::log_err(&format!("{}: {e}", op.name()));
                e.pam_code()
            }
        };
        if matches!(op, Op::Authenticate | Op::Chauthtok) && code != PamCode::Incomplete.as_i32() {
            self.await_timer(code);
        }
        code
    }

    /// Tell the kernel's audit system what happened, as libpam does from
    /// inside the application. Returns the code for the application:
    /// `code`, or `PAM_SYSTEM_ERR` if the record could not be written.
    fn audit(&mut self, event: oxipam_client::audit::Event, code: c_int, grantors: &[u8]) -> c_int {
        self.audited = true;
        let subject = oxipam_client::audit::Subject {
            user: self.items.user.as_deref().map(CStr::to_bytes),
            rhost: self.items.rhost.as_deref().map(CStr::to_bytes),
            tty: self.items.tty.as_deref().map(CStr::to_bytes),
        };
        oxipam_client::audit::record(event, code, grantors, &subject, &mut |line| {
            crate::log_at(libc::LOG_CRIT, &format!("PAM {line}"));
        })
    }

    /// `_pam_await_timer`.
    fn await_timer(&mut self, status: c_int) {
        let delay = compute_delay(self.delay_begin, self.delay.value());
        if !self.delay_fn.is_null() {
            // SAFETY: the application registered this pointer as a
            // PAM_FAIL_DELAY callback, whose documented type is DelayFn.
            let f: crate::ffi::DelayFn = unsafe { std::mem::transmute(self.delay_fn) };
            // SAFETY: called as the PAM API documents: status, microseconds
            // and the conversation's appdata_ptr.
            unsafe { f(status, delay, self.conv.appdata_ptr) };
        } else if status != PamCode::Success.as_i32() && self.delay.is_set() && delay > 0 {
            std::thread::sleep(std::time::Duration::from_micros(u64::from(delay)));
        }
        self.delay.reset();
    }
}

/// The application's conversation function.
pub struct AppConv(pub pam_conv);

/// A stack call's way back to the application: its conversation function,
/// and what this handle has done to the process.
pub struct AppLink<'a> {
    pub conv: AppConv,
    pub keyring: &'a mut crate::effects::Keyring,
}

/// Overwrite and free a string the application allocated with malloc.
///
/// # Safety
/// `p` must be NULL or a NUL-terminated string from `malloc`.
pub unsafe fn wipe_free(p: *mut c_char) {
    if p.is_null() {
        return;
    }
    // SAFETY: caller guarantees a NUL-terminated malloc'd string.
    unsafe {
        let n = libc::strlen(p);
        libc::explicit_bzero(p.cast(), n);
        libc::free(p.cast());
    }
}

impl AppConv {
    /// Call the application's callback with `msgs`.
    pub fn run(&mut self, msgs: &[ConvMsg]) -> Result<Vec<Option<Secret>>, i32> {
        let Some(func): Option<ConvFn> = self.0.conv else {
            return Err(PamCode::ConvErr.as_i32());
        };
        if msgs.is_empty() || msgs.len() > PAM_MAX_NUM_MSG {
            return Err(PamCode::ConvErr.as_i32());
        }
        let texts: Vec<CString> = msgs.iter().map(|m| cstring(&m.text)).collect();
        // One contiguous array of structs plus an array of pointers into
        // it: correct for both the Linux and the Solaris reading of `msg`.
        let structs: Vec<pam_message> = msgs
            .iter()
            .zip(&texts)
            .map(|(m, t)| pam_message { msg_style: m.style as c_int, msg: t.as_ptr() })
            .collect();
        let mut ptrs: Vec<*const pam_message> = structs.iter().map(|s| s as *const pam_message).collect();
        let mut resp: *mut pam_response = ptr::null_mut();

        // SAFETY: `func` is the callback the application gave to pam_start
        // or pam_set_item(PAM_CONV). We pass num_msg valid message pointers
        // that live until it returns, and a place for the response array.
        let rc = unsafe { func(msgs.len() as c_int, ptrs.as_mut_ptr(), &mut resp, self.0.appdata_ptr) };

        if rc != PamCode::Success.as_i32() {
            if !resp.is_null() {
                crate::log_err("unexpected response from failed conversation function");
                // Like the C library we take the array; its entries are in
                // an unknown state after a failure and are left alone.
                // SAFETY: a non-NULL `resp` is the application's malloc'd array.
                unsafe { libc::free(resp.cast()) };
            }
            return Err(rc);
        }
        if resp.is_null() {
            // Allowed when no message asked for input.
            let wants_input = msgs.iter().any(|m| matches!(m.style, PAM_PROMPT_ECHO_OFF | PAM_PROMPT_ECHO_ON));
            return if wants_input { Err(PamCode::ConvErr.as_i32()) } else { Ok(msgs.iter().map(|_| None).collect()) };
        }
        let mut out = Vec::with_capacity(msgs.len());
        for i in 0..msgs.len() {
            // SAFETY: on success the application returned an array of
            // num_msg responses (the PAM conversation contract).
            let r = unsafe { &mut *resp.add(i) };
            if r.resp.is_null() {
                out.push(None);
            } else {
                // SAFETY: a non-NULL resp is a NUL-terminated malloc'd string.
                let bytes = unsafe { CStr::from_ptr(r.resp) }.to_bytes();
                out.push(Some(Secret::from_slice(bytes)));
                // SAFETY: as above; we own it now and must free it.
                unsafe { wipe_free(r.resp) };
                r.resp = ptr::null_mut();
            }
        }
        // SAFETY: the array itself is malloc'd by the application.
        unsafe { libc::free(resp.cast()) };
        Ok(out)
    }
}

impl Converse for AppLink<'_> {
    fn converse(&mut self, msgs: &[ConvMsg]) -> Result<Vec<Option<Secret>>, i32> {
        self.conv.run(msgs)
    }

    fn apply(&mut self, effects: &[oxipam_proto::wire::Effect]) -> Vec<u32> {
        crate::effects::apply(effects, self.keyring)
    }

    /// What `pam_syslog` does inside an application: `LOG_AUTHPRIV`, the
    /// application's own identity, the module's line as it is.
    fn log(&mut self, prio: u8, text: &[u8]) {
        crate::log_at(libc::c_int::from(prio & 7), &String::from_utf8_lossy(text));
    }
}
