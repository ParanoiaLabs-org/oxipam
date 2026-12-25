//! Modules without a native port: C modules run by a helper process.
//!
//! One helper (`oxipam-modhost`) serves one transaction. It is started the
//! first time the transaction reaches a hosted module, keeps the modules it
//! loaded and their `pam_set_data` state until the transaction ends, and
//! then runs their cleanups and exits. The daemon never maps a module into
//! its own address space, and neither does the application.
//!
//! What a hosted module cannot do is change the *application's* process:
//! resource limits, keyrings, namespaces, group lists and the like would
//! apply to the helper. Modules of that kind need a native port, which
//! returns the change as an effect for the client to apply.

use crate::log::Prio;
use crate::module::{Ctx, Module};
use crate::sandbox::{Level, Needs};
use crate::userdb::{getpwnam, getpwuid};
use oxipam_proto::hostwire::{Channel, FromHost, HostState, ToHost};
use oxipam_proto::{Op, PamCode};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Modules known to act on the process they run in. Hosting them does no
/// harm but does not do what the administrator expects, so the daemon says
/// so in the log.
pub const PROCESS_BOUND: &[&str] = &[
    "pam_limits", "pam_systemd", "pam_keyinit", "pam_namespace", "pam_mount", "pam_group", "pam_cap",
    "pam_selinux", "pam_apparmor", "pam_umask", "pam_loginuid", "pam_tty_audit", "pam_systemd_home",
    "pam_setquota", "pam_sepermit",
];

/// A running module host.
pub struct HostProc {
    /// What it was started with; it cannot get more.
    may: Needs,
    process: Process,
    chan: Channel,
}

/// The helper's process, for ending it whatever a module is doing.
enum Process {
    /// Ours, to be reaped as well.
    Child(Child),
    /// The service manager's. A descriptor, not a number, so that it can
    /// never come to mean some other process.
    Served(OwnedFd),
}

impl HostProc {
    fn spawn(program: &Path, may: Needs) -> std::io::Result<HostProc> {
        let (ours, theirs) = UnixStream::pair()?;
        let child = Command::new(program)
            .args(may.to_args())
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .env_clear()
            .env("PATH", "/run/current-system/sw/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            .spawn()?;
        Ok(HostProc { may, process: Process::Child(child), chan: Channel::direct(ours) })
    }

    /// Have the service manager start one, by connecting to `socket`.
    fn request(socket: &Path, may: Needs) -> std::io::Result<HostProc> {
        let mut chan = Channel::served(UnixStream::connect(socket)?);
        // A manager that is stuck must not hang a login: the helper speaks
        // first, before it does anything that could take time.
        chan.stream().set_read_timeout(Some(Duration::from_secs(20)))?;
        let FromHost::Ready { pid } = chan.recv()? else {
            return Err(std::io::ErrorKind::InvalidData.into());
        };
        chan.stream().set_read_timeout(None)?;
        let pid = i32::try_from(pid).ok().and_then(Pid::from_raw).ok_or(std::io::ErrorKind::InvalidData)?;
        let handle = pidfd_open(pid, PidfdFlags::empty())?;
        let start = ToHost::Start { args: may.to_args().into_iter().map(|a| a.into_encoded_bytes()).collect() };
        // The number may have been given to another process before the
        // descriptor was made, but only if the helper has ended, and then
        // its end of the channel is closed by now.
        let mut end = [PollFd::new(chan.stream(), PollFlags::RDHUP)];
        if poll(&mut end, Some(&Timespec::default()))? != 0 {
            return Err(std::io::ErrorKind::BrokenPipe.into());
        }
        chan.send(&start)?;
        Ok(HostProc { may, process: Process::Served(handle), chan })
    }

    /// A helper from wherever one is to be had.
    fn obtain(program: &Path, socket: Option<&Path>, may: Needs, log: &dyn Fn(&str)) -> std::io::Result<HostProc> {
        if let Some(socket) = socket {
            match HostProc::request(socket, may.clone()) {
                Ok(p) => return Ok(p),
                Err(e) => log(&format!("no helper from {}: {e}; starting one", socket.display())),
            }
        }
        HostProc::spawn(program, may)
    }

    fn send(&mut self, msg: &ToHost) -> std::io::Result<()> {
        Ok(self.chan.send(msg)?)
    }

    fn recv(&mut self) -> std::io::Result<FromHost> {
        Ok(self.chan.recv()?)
    }

    /// `pam_end`: let the modules' cleanups run, then reap the helper.
    ///
    /// What the cleanups log goes to `log`.
    pub(crate) fn end(mut self, status: u32, log: &mut dyn FnMut(Prio, &str)) {
        // A cleanup that hangs must not hang the daemon.
        let _ = self.chan.stream().set_read_timeout(Some(Duration::from_secs(10)));
        if self.send(&ToHost::End { status }).is_ok() {
            while let Ok(msg) = self.recv() {
                match msg {
                    FromHost::Ended => break,
                    FromHost::Log { prio: p, text } => log(prio(p), &String::from_utf8_lossy(&text)),
                    _ => {}
                }
            }
        }
        // Dropping `self` kills and reaps whatever is left.
    }
}

impl Drop for HostProc {
    fn drop(&mut self) {
        match &mut self.process {
            Process::Child(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            Process::Served(handle) => {
                // Hearing that nobody is there any more, or having said
                // that it is done, it leaves by itself.
                let _ = self.chan.stream().shutdown(std::net::Shutdown::Both);
                let mut left = [PollFd::new(&*handle, PollFlags::IN)];
                let second = Timespec { tv_sec: 1, tv_nsec: 0 };
                if !matches!(poll(&mut left, Some(&second)), Ok(1..)) {
                    let _ = pidfd_send_signal(&*handle, Signal::KILL);
                }
            }
        }
    }
}

/// A module that runs in the module host.
pub struct Hosted {
    pub path: PathBuf,
    pub name: String,
    pub program: PathBuf,
    /// `Legacy::socket`.
    pub socket: Option<PathBuf>,
    /// `Legacy::no_sandbox`.
    pub no_sandbox: bool,
}

fn prio(p: u8) -> Prio {
    match p {
        0 => Prio::Emerg,
        1 => Prio::Alert,
        2 => Prio::Crit,
        3 => Prio::Err,
        4 => Prio::Warning,
        5 => Prio::Notice,
        6 => Prio::Info,
        _ => Prio::Debug,
    }
}

/// The variables of the caller's environment that modules look at
/// (`HOST_ENV`). For privileged callers only: a module that runs with the
/// daemon's rights must not be steered by an ordinary user's variables.
/// (A setuid program is privileged, and its variables do come from the
/// user; its modules see them with Linux-PAM too, and run with the user's
/// real uid here as they do there.)
fn application_env(cx: &Ctx<'_>) -> Vec<Vec<u8>> {
    let peer = &cx.tx.peer;
    if !peer.is_root() {
        return Vec::new();
    }
    let path = cx.tx.host.paths.proc.join(peer.pid.to_string()).join("environ");
    let Ok(raw) = std::fs::read(path) else { return Vec::new() };
    let wanted = |kv: &&[u8]| {
        kv.iter().position(|&b| b == b'=').is_some_and(|eq| oxipam_proto::hostwire::HOST_ENV.iter().any(|n| n.as_bytes() == &kv[..eq]))
    };
    raw.split(|&b| b == 0).filter(wanted).take(16).map(<[u8]>::to_vec).collect()
}

/// Home directories of the user and of the caller.
fn homes(cx: &Ctx<'_>) -> Vec<PathBuf> {
    let paths = &cx.tx.host.paths;
    let user = cx.tx.items().user.as_deref().and_then(|u| getpwnam(paths, u));
    [user, getpwuid(paths, cx.tx.peer.ruid)].into_iter().flatten().map(|pw| PathBuf::from(pw.dir)).collect()
}

impl Hosted {
    fn call(&self, cx: &mut Ctx<'_>, op: Op, flags: u32, args: &[String]) -> std::io::Result<i32> {
        let mut needs = match self.no_sandbox {
            false => cx.tx.hosted_needs.clone(),
            true => Needs { level: Level::Open, ..Needs::default() },
        };
        needs.settle(&cx.tx.host.paths, homes(cx));
        let mut proc = match cx.tx.hosted.take() {
            Some(p) if p.may.cover(&needs) => p,
            other => {
                // The application changed the service or the user, and the
                // modules now need what the helper gave up. Start over;
                // the modules' own data goes with it.
                if let Some(old) = other {
                    old.end(0, &mut |prio, line| {
                        cx.log_line(prio, line);
                    });
                }
                let log = &cx.tx.host.log;
                HostProc::obtain(&self.program, self.socket.as_deref(), needs, &|line| {
                    log.log(Prio::Warning, line);
                })?
            }
        };
        if PROCESS_BOUND.contains(&self.name.as_str()) {
            cx.tx.host.log.log(
                Prio::Warning,
                &format!("{} acts on the process it runs in; run from its .so it cannot change the application", self.name),
            );
        }
        let st = HostState {
            state: cx.tx.export_state(),
            authtok: cx.tx.authtok.as_ref().map(|s| s.duplicate()),
            oldauthtok: cx.tx.oldauthtok.as_ref().map(|s| s.duplicate()),
            fail_user: cx.tx.former.fail_user.map(|c| c.as_i32() as u32),
            login: cx.tx.peek_login_name().map(String::into_bytes),
        };
        proc.send(&ToHost::Invoke {
            path: self.path.as_os_str().as_encoded_bytes().to_vec(),
            op,
            flags,
            args: args.iter().map(|a| a.as_bytes().to_vec()).collect(),
            ruid: cx.tx.peer.ruid,
            rgid: cx.tx.peer.rgid,
            env: application_env(cx),
            st,
        })?;
        loop {
            match proc.recv()? {
                FromHost::Conv { msgs } => {
                    let reply = match cx.conv.get_mut().converse(&msgs) {
                        Ok(replies) => ToHost::ConvReply { rc: 0, replies },
                        Err(code) => ToHost::ConvReply { rc: code.as_i32() as u32, replies: Vec::new() },
                    };
                    proc.send(&reply)?;
                }
                FromHost::Log { prio: p, text } => {
                    // Already in Linux-PAM's form.
                    cx.log_line(prio(p), &String::from_utf8_lossy(&text));
                }
                FromHost::Done { code, st, delay } => {
                    cx.tx.import_hosted(st);
                    if let Some(usec) = delay {
                        cx.tx.fail_delay(usec);
                    }
                    cx.tx.hosted = Some(proc);
                    return Ok(code as i32);
                }
                FromHost::Ended | FromHost::Ready { .. } => return Err(std::io::ErrorKind::InvalidData.into()),
            }
        }
    }
}

impl Module for Hosted {
    fn is_hosted(&self, _op: Op, _args: &[String]) -> bool {
        true
    }

    fn raw_call(&self, cx: &mut Ctx<'_>, op: Op, flags: u32, args: &[String]) -> Option<i32> {
        Some(match self.call(cx, op, flags, args) {
            Ok(code) => code,
            Err(e) => {
                // The helper could not start, or died under the module (a
                // crash in C code). Inside an application that would have
                // taken the application down; here it fails this entry.
                cx.tx.host.log.log(
                    Prio::Err,
                    &format!("{}: module host failed: {e} ({})", self.name, self.path.display()),
                );
                PamCode::SystemErr.as_i32()
            }
        })
    }
}

/// A native module backed by its C original: an operation the port says
/// it does not provide yet (`Module::not_ported`) is run from the `.so`. This is how a module can be
/// ported one operation at a time (`pam_unix` leaves changing a password on
/// a NIS server to Linux-PAM's code).
pub struct Fallback {
    pub native: std::sync::Arc<dyn Module>,
    pub hosted: Hosted,
}

impl Module for Fallback {
    fn is_hosted(&self, op: Op, args: &[String]) -> bool {
        self.native.not_ported(op, args)
    }

    fn raw_call(&self, cx: &mut Ctx<'_>, op: Op, flags: u32, args: &[String]) -> Option<i32> {
        if self.native.not_ported(op, args) {
            return self.hosted.raw_call(cx, op, flags, args);
        }
        let code = match op {
            Op::Authenticate => self.native.authenticate(cx, flags, args),
            Op::Setcred => self.native.setcred(cx, flags, args),
            Op::AcctMgmt => self.native.acct_mgmt(cx, flags, args),
            Op::OpenSession => self.native.open_session(cx, flags, args),
            Op::CloseSession => self.native.close_session(cx, flags, args),
            Op::Chauthtok => self.native.chauthtok(cx, flags, args),
        };
        Some(code.as_i32())
    }
}
