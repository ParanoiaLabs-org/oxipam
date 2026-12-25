//! Module-host mode: run PAM modules written in C for the daemon.
//!
//! The daemon starts `oxipam-modhost` for a transaction that uses a module
//! without a native port. That program calls [`oxipam_host_main`], which
//! loads the module with `dlopen`, calls its `pam_sm_*` function, and
//! serves the module-side PAM API (`pam_get_item`, `pam_set_data`,
//! `pam_get_authtok`, ...) from a handle that lives in this process.
//! Items, tokens and environment travel with every call; the conversation
//! and the log go back to the daemon.
//!
//! The module finds these functions because this library *is* the
//! `libpam.so.0` already loaded in the host process, so the dynamic linker
//! binds the module's imports to it.

use crate::ffi::{CleanupFn, pam_conv, pam_message, pam_response};
use crate::guard;
use crate::handle::{Handle, cstring};
use crate::sandbox::{self, Grant};
use libc::{c_char, c_int, c_void};
use oxipam_proto::consts::*;
use oxipam_proto::hostwire::{Channel, FromHost, HostState, ToHost};
use oxipam_proto::wire::ConvMsg;
use oxipam_proto::{Op, PamCode, Secret};
use std::ffi::{CStr, CString};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::ptr;
use zeroize::Zeroize;

/// One `pam_set_data` entry.
pub struct DataEntry {
    pub name: CString,
    pub data: *mut c_void,
    pub cleanup: Option<CleanupFn>,
}

/// What a host-mode handle has beyond an application's.
pub struct HostSide {
    chan: Channel,
    pub authtok: Option<CString>,
    pub oldauthtok: Option<CString>,
    /// The application's login name, from the daemon, and whether the
    /// running module asked for it (`pam_modutil_getlogin`).
    pub login: Option<CString>,
    pub login_used: bool,
    /// Newest first, like Linux-PAM's list.
    pub data: Vec<DataEntry>,
    /// Arguments of the module that is running (`pam_get_authtok` reads
    /// `use_first_pass` and friends from them).
    pub args: Vec<CString>,
    pub mod_name: String,
    pub op: Op,
    pub delay: Option<u32>,
    pub authtok_verified: bool,
    /// Loaded modules: path and `dlopen` handle.
    modules: Vec<(Vec<u8>, *mut c_void)>,
}

type SmFn = unsafe extern "C" fn(*mut Handle, c_int, c_int, *mut *const c_char) -> c_int;

fn wipe(slot: &mut Option<CString>) {
    if let Some(c) = slot.take() {
        let mut b = c.into_bytes();
        b.zeroize();
    }
}

fn set_token(slot: &mut Option<CString>, new: Option<&[u8]>) {
    let same = match (&*slot, new) {
        (Some(old), Some(n)) => old.as_bytes() == n,
        (None, None) => true,
        _ => false,
    };
    if !same {
        wipe(slot);
        *slot = new.map(cstring);
    }
}

impl HostSide {
    /// The value of a module option: `name` alone gives `""`,
    /// `name=value` gives `value` (`get_option` in `pam_get_authtok.c`).
    pub fn option(&self, name: &str) -> Option<String> {
        for a in &self.args {
            let a = a.to_bytes();
            if a == name.as_bytes() {
                return Some(String::new());
            }
            if a.len() > name.len() && a.starts_with(name.as_bytes()) && a[name.len()] == b'=' {
                return Some(String::from_utf8_lossy(&a[name.len() + 1..]).into_owned());
            }
        }
        None
    }

    pub fn set_authtok(&mut self, old: bool, value: Option<&[u8]>) {
        set_token(if old { &mut self.oldauthtok } else { &mut self.authtok }, value);
    }

    /// Out of turn (a module's cleanup that wants to ask something, a
    /// thread that a module left behind) nothing is sent.
    fn send(&mut self, msg: &FromHost) -> bool {
        self.chan.send(msg).is_ok()
    }

    fn recv(&mut self) -> Option<ToHost> {
        self.chan.recv().ok()
    }

    /// `pam_syslog` from a module: the daemon writes the log.
    pub fn log(&mut self, prio: c_int, service: &str, text: &str) {
        let ty = match self.op {
            Op::Authenticate => "auth",
            Op::Setcred => "setcred",
            Op::AcctMgmt => "account",
            Op::OpenSession | Op::CloseSession => "session",
            Op::Chauthtok => "chauthtok",
        };
        // No module is running while cleanups run at the end
        // (`pamh->mod_name` is NULL then): Linux-PAM's prefix is "PAM".
        let line = match self.mod_name.as_str() {
            "" => format!("PAM {text}"),
            name => format!("{name}({service}:{ty}): {text}"),
        };
        let mut bytes = line.into_bytes();
        bytes.truncate(4096);
        self.send(&FromHost::Log { prio: (prio & 7) as u8, text: bytes });
    }
}

/// The conversation function modules see: ask the daemon, which asks the
/// application.
unsafe extern "C" fn host_conv(
    num_msg: c_int,
    msg: *mut *const pam_message,
    resp: *mut *mut pam_response,
    appdata: *mut c_void,
) -> c_int {
    const CONV_ERR: c_int = PamCode::ConvErr as c_int;
    guard(CONV_ERR, || {
        if num_msg <= 0 || num_msg as usize > PAM_MAX_NUM_MSG || msg.is_null() || resp.is_null() || appdata.is_null() {
            return CONV_ERR;
        }
        let mut msgs = Vec::with_capacity(num_msg as usize);
        for i in 0..num_msg as usize {
            // SAFETY: the caller passes `num_msg` message pointers (the
            // Linux-PAM convention: an array of pointers).
            let m = unsafe { *msg.add(i) };
            if m.is_null() {
                return CONV_ERR;
            }
            // SAFETY: checked non-NULL; a `pam_message` by contract.
            let m = unsafe { &*m };
            let text = if m.msg.is_null() {
                Vec::new()
            } else {
                // SAFETY: a non-NULL msg is a C string.
                unsafe { CStr::from_ptr(m.msg) }.to_bytes().to_vec()
            };
            msgs.push(ConvMsg { style: m.msg_style as u32, text });
        }
        // SAFETY: appdata is the host handle (set in `host_main`); only the
        // `host` field is touched here.
        let Some(host) = (unsafe { (*appdata.cast::<Handle>()).host.as_mut() }) else { return CONV_ERR };
        if !host.send(&FromHost::Conv { msgs }) {
            return CONV_ERR;
        }
        let Some(ToHost::ConvReply { rc, replies }) = host.recv() else { return CONV_ERR };
        if rc != 0 {
            return rc as c_int;
        }
        if replies.len() != num_msg as usize {
            return CONV_ERR;
        }
        // SAFETY: calloc of num_msg response structs; modules free it.
        let arr = unsafe { libc::calloc(num_msg as usize, std::mem::size_of::<pam_response>()) }.cast::<pam_response>();
        if arr.is_null() {
            return PamCode::BufErr as c_int;
        }
        for (i, r) in replies.iter().enumerate() {
            if let Some(s) = r {
                // SAFETY: `arr` has num_msg elements; strndup copies s.len()
                // bytes and adds a NUL.
                unsafe { (*arr.add(i)).resp = libc::strndup(s.expose().as_ptr().cast(), s.len()) };
            }
        }
        // SAFETY: checked non-NULL.
        unsafe { *resp = arr };
        PamCode::Success as c_int
    })
}

fn sm_symbol(op: Op) -> &'static CStr {
    match op {
        Op::Authenticate => c"pam_sm_authenticate",
        Op::Setcred => c"pam_sm_setcred",
        Op::AcctMgmt => c"pam_sm_acct_mgmt",
        Op::OpenSession => c"pam_sm_open_session",
        Op::CloseSession => c"pam_sm_close_session",
        Op::Chauthtok => c"pam_sm_chauthtok",
    }
}

fn module_name(path: &[u8]) -> String {
    let base = path.rsplit(|b| *b == b'/').next().unwrap_or(path);
    let base = base.strip_suffix(b".so").unwrap_or(base);
    String::from_utf8_lossy(base).into_owned()
}

/// Load (once) and call one module function.
///
/// # Safety
/// `h` must be the live host handle and no reference to it may be held by
/// the caller across this call: the module calls back into the PAM API,
/// which borrows the handle again.
unsafe fn run_module(h: *mut Handle, path: &[u8], op: Op, flags: u32, args: &[Vec<u8>]) -> c_int {
    const UNKNOWN: c_int = PamCode::ModuleUnknown as c_int;
    let service;
    let dl = {
        // SAFETY: per the function contract; this borrow ends before the
        // module is called.
        let hr = unsafe { &mut *h };
        service = hr.items.service.as_ref().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let Some(host) = hr.host.as_mut() else { return UNKNOWN };
        host.args = args.iter().map(|a| cstring(a)).collect();
        host.mod_name = module_name(path);
        host.op = op;
        host.delay = None;
        match host.modules.iter().find(|(p, _)| p == path) {
            Some((_, dl)) => *dl,
            None => {
                let Ok(cpath) = CString::new(path) else { return UNKNOWN };
                // SAFETY: a valid C string; RTLD_NOW as Linux-PAM uses.
                let dl = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW) };
                if dl.is_null() {
                    // SAFETY: dlerror returns NULL or a C string.
                    let why = unsafe {
                        let e = libc::dlerror();
                        if e.is_null() { String::new() } else { CStr::from_ptr(e).to_string_lossy().into_owned() }
                    };
                    host.log(libc::LOG_ERR, &service, &format!("unable to dlopen({}): {}", String::from_utf8_lossy(path), why));
                    return UNKNOWN;
                }
                host.modules.push((path.to_vec(), dl));
                dl
            }
        }
    };
    // SAFETY: `dl` is a live dlopen handle; the name is a C string.
    let sym = unsafe { libc::dlsym(dl, sm_symbol(op).as_ptr()) };
    if sym.is_null() {
        return UNKNOWN;
    }
    // SAFETY: the PAM module ABI: `pam_sm_*` have this signature.
    let func: SmFn = unsafe { std::mem::transmute::<*mut c_void, SmFn>(sym) };
    let mut argv: Vec<*const c_char> = {
        // SAFETY: as above; short borrow to copy the pointers out. The
        // CStrings stay alive in `host.args` until the next call.
        let hr = unsafe { &*h };
        hr.host.as_ref().map(|x| x.args.iter().map(|a| a.as_ptr()).collect()).unwrap_or_default()
    };
    let argc = argv.len() as c_int;
    argv.push(ptr::null());
    // SAFETY: the module contract: handle, flags, argc, argv (NULL-ended).
    unsafe { func(h, flags as c_int, argc, argv.as_mut_ptr()) }
}

fn import(h: &mut Handle, st: HostState) {
    h.absorb_state(st.state);
    h.fail_user = st.fail_user.map_or(0, |c| c as c_int);
    if let Some(host) = h.host.as_mut() {
        host.login = st.login.and_then(|l| CString::new(l).ok());
        host.login_used = false;
        set_token(&mut host.authtok, st.authtok.as_ref().map(Secret::expose));
        set_token(&mut host.oldauthtok, st.oldauthtok.as_ref().map(Secret::expose));
    }
}

fn export(h: &Handle) -> HostState {
    let tok = |o: &Option<CString>| o.as_ref().map(|c| Secret::from_slice(c.as_bytes()));
    HostState {
        state: h.wire_state(),
        authtok: h.host.as_ref().and_then(|x| tok(&x.authtok)),
        oldauthtok: h.host.as_ref().and_then(|x| tok(&x.oldauthtok)),
        fail_user: (h.fail_user != 0).then_some(h.fail_user as u32),
        login: h.host.as_ref().filter(|x| x.login_used).and_then(|x| x.login.as_ref()).map(|c| c.as_bytes().to_vec()),
    }
}

/// `_pam_free_data`: run every cleanup, newest entry first.
///
/// # Safety
/// As for `run_module`: no outstanding borrow of `*h`.
unsafe fn free_data(h: *mut Handle, status: c_int) {
    loop {
        let entry = {
            // SAFETY: short borrow; released before the callback runs.
            let hr = unsafe { &mut *h };
            match hr.host.as_mut() {
                Some(host) if !host.data.is_empty() => host.data.remove(0),
                _ => break,
            }
        };
        if let Some(f) = entry.cleanup {
            // SAFETY: the callback the module registered with pam_set_data,
            // called as documented.
            unsafe { f(h, entry.data, status) };
        }
    }
}

/// Move the daemon's socket away from the standard descriptors, so that a
/// module reading stdin or printing cannot disturb the protocol.
///
/// The host ends when the daemon closes this socket, which also happens if
/// the daemon dies. A parent-death signal would be the wrong tool: Linux
/// sends it when the *thread* that started the process exits, and that
/// thread serves one connection, while the transaction can go on with
/// another (a forked child of the application that attached).
fn claim_channel(fd: c_int) -> Option<UnixStream> {
    // SAFETY: descriptor housekeeping on descriptors this process owns;
    // every call is checked.
    unsafe {
        let moved = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10);
        if moved < 0 {
            return None;
        }
        if fd <= 2 {
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if null < 0 || libc::dup2(null, fd) != fd {
                return None;
            }
            if null != fd {
                libc::close(null);
            }
        } else {
            libc::close(fd);
        }
        Some(UnixStream::from_raw_fd(moved))
    }
}

/// Show modules the application's variables that they look at
/// (`HOST_ENV`), and no older value of them.
fn take_environment(env: &[Vec<u8>]) {
    for name in oxipam_proto::hostwire::HOST_ENV {
        let value = env.iter().find_map(|kv| kv.strip_prefix(name.as_bytes())?.strip_prefix(b"="));
        let name = cstring(name.as_bytes());
        // SAFETY: valid C strings, copied by setenv; this process has one
        // thread, so nobody reads the environment meanwhile.
        unsafe {
            match value {
                Some(v) => libc::setenv(name.as_ptr(), cstring(v).as_ptr(), 1),
                None => libc::unsetenv(name.as_ptr()),
            };
        }
    }
}

/// Make the application's real ids this process's real ids, keeping the
/// effective ones. Inside a setuid program a module sees exactly that
/// pair, and modules decide by it who is asking.
fn take_real_ids(ruid: u32, rgid: u32) {
    const KEEP: u32 = u32::MAX;
    // SAFETY: plain system calls with integer arguments. They fail with
    // EPERM when the host is not privileged and the ids differ; then the
    // host keeps its own, which are the unprivileged daemon's.
    unsafe {
        if libc::getgid() != rgid {
            libc::setresgid(rgid, KEEP, KEEP);
        }
        if libc::getuid() != ruid {
            libc::setresuid(ruid, KEEP, KEEP);
        }
    }
}

/// The same as in `HostProc::spawn` in the engine.
const HELPER_PATH: &CStr = c"/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The first exchange with a daemon that did not start this process: say
/// who we are, hear what our modules may do.
///
/// The service manager's variables go: a module sees the environment it
/// would see in a helper that the daemon started.
fn introduce(chan: &mut Channel) -> Option<Vec<Vec<u8>>> {
    // SAFETY: one thread, static strings.
    unsafe {
        libc::clearenv();
        libc::setenv(c"PATH".as_ptr(), HELPER_PATH.as_ptr(), 1);
    }
    chan.send(&FromHost::Ready { pid: std::process::id() }).ok()?;
    match chan.recv().ok()? {
        ToHost::Start { args } => Some(args),
        _ => None,
    }
}

fn host_main(chan: Channel) -> c_int {
    let h = Box::into_raw(Box::new(Handle::new(pam_conv { conv: Some(host_conv), appdata_ptr: ptr::null_mut() })));
    // SAFETY: `h` was just allocated and is not shared yet.
    unsafe {
        (*h).conv.appdata_ptr = h.cast();
        (*h).host = Some(Box::new(HostSide {
            chan,
            authtok: None,
            oldauthtok: None,
            login: None,
            login_used: false,
            data: Vec::new(),
            args: Vec::new(),
            mod_name: String::new(),
            op: Op::Authenticate,
            delay: None,
            authtok_verified: false,
            modules: Vec::new(),
        }));
    }
    let mut status = 0;
    loop {
        // SAFETY: `h` is live; short borrow.
        let msg = unsafe { (*h).host.as_mut() }.and_then(|x| x.recv());
        match msg {
            Some(ToHost::Invoke { path, op, flags, args, ruid, rgid, env, st }) => {
                take_real_ids(ruid, rgid);
                take_environment(&env);
                // SAFETY: `h` is live; the borrow ends with the statement.
                import(unsafe { &mut *h }, st);
                // SAFETY: no borrow of `*h` is held here.
                let code = unsafe { run_module(h, &path, op, flags, &args) };
                // SAFETY: the module has returned; short borrow.
                let hr = unsafe { &mut *h };
                let done = FromHost::Done { code: code as u32, st: export(hr), delay: hr.host.as_ref().and_then(|x| x.delay) };
                if !hr.host.as_mut().is_some_and(|x| x.send(&done)) {
                    break;
                }
            }
            Some(ToHost::End { status: s }) => {
                status = s as c_int;
                // SAFETY: short borrow.
                if let Some(x) = unsafe { (*h).host.as_mut() } {
                    x.mod_name.clear();
                }
                // SAFETY: no borrow of `*h` is held here.
                unsafe { free_data(h, status) };
                // SAFETY: short borrow.
                if let Some(x) = unsafe { (*h).host.as_mut() } {
                    x.send(&FromHost::Ended);
                }
                return 0;
            }
            // The daemon went away or sent nonsense: clean up and leave.
            Some(ToHost::ConvReply { .. } | ToHost::Start { .. }) | None => break,
        }
    }
    // SAFETY: no borrow of `*h` is held here.
    unsafe { free_data(h, status) };
    1
}

/// Entry point of the `oxipam-modhost` program. `fd` is a socket to the
/// daemon.
///
/// # Safety
/// `fd` must be an open descriptor that the caller hands over; `argc` and
/// `argv` what `main` got.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxipam_host_main(fd: c_int, argc: c_int, argv: *const *const c_char) -> c_int {
    guard(1, || {
        // SAFETY: `main` gets `argc` terminated strings.
        let mut args: Vec<Vec<u8>> =
            (1..argc.max(1) as usize).map(|i| unsafe { CStr::from_ptr(*argv.add(i)) }.to_bytes().to_vec()).collect();
        let check = args.first().is_some_and(|a| a == b"--check");
        if check {
            args.remove(0);
        }
        // Started by the service manager for a connection of the daemon:
        // what would be on the command line comes as the first message.
        let mut chan = None;
        if !check && args.len() == 1 && args[0] == b"--served" {
            let Some(mut c) = claim_channel(fd).map(Channel::served) else { return 1 };
            let Some(told) = introduce(&mut c) else { return 1 };
            args = told;
            chan = Some(c);
        }
        let Some(grant) = Grant::parse(&args) else {
            eprintln!("oxipam-modhost: started by oxipamd to run PAM modules; not for use by hand");
            return 2;
        };
        let report = sandbox::enter(&grant);
        if check {
            for (step, ok) in &report.steps {
                println!("{}  {step}", if *ok { "yes" } else { "no " });
            }
            return c_int::from(report.steps.iter().any(|(_, ok)| !ok));
        }
        match chan.or_else(|| claim_channel(fd).map(Channel::direct)) {
            Some(chan) => host_main(chan),
            None => 1,
        }
    })
}
