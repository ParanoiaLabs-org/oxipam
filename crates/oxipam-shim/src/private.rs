//! A private engine, for when the system daemon cannot be reached.
//!
//! PAM decides who gets in, so "the daemon is down" must not mean "nobody
//! can log in to fix it". A caller that is already root starts the engine
//! as a child, connected by a socket pair, and uses it for this one
//! transaction. Nothing is gained by anyone: the caller is root and runs a
//! root-owned program at a fixed path with an empty environment, and the
//! stack still runs outside the caller's address space.
//!
//! Callers that are not root get no fallback. They could not read the
//! account database anyway, and they fail closed as before.

use std::ffi::CString;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::ptr;

/// The engine program. Fixed when the library is built; a setuid program
/// must not take it from anywhere an invoker controls.
pub fn program() -> &'static str {
    option_env!("OXIPAM_DAEMON").unwrap_or("/usr/sbin/oxipamd")
}

/// For tests and development: an engine named by the environment. Callers
/// check `secure_execution()` first.
pub fn program_override() -> Option<String> {
    std::env::var("OXIPAM_PRIVATE_ENGINE").ok().filter(|p| p.starts_with('/'))
}

/// Start `program --stdio` with one end of a socket pair as its standard
/// input, and return the other end.
///
/// The engine is a grandchild that nobody waits for (the application may
/// have its own ideas about `SIGCHLD` and `wait`), in a session of its own
/// (a Ctrl-C meant for the application should not kill it mid-answer). It
/// exits when the connection closes.
pub fn spawn(program: &str) -> io::Result<UnixStream> {
    let (ours, theirs) = UnixStream::pair()?;
    // The engine wants to know who writes each message (a forked child of
    // ours may). Asked for here, before the first message is sent.
    let on: libc::c_int = 1;
    // SAFETY: a valid descriptor, and an option value of the stated size.
    let r = unsafe {
        libc::setsockopt(
            theirs.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            ptr::from_ref(&on).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    let prog = CString::new(program).map_err(|_| io::ErrorKind::InvalidInput)?;
    let argv = [c"oxipamd".as_ptr(), c"--stdio".as_ptr(), ptr::null()];
    let envp: [*const libc::c_char; 1] = [ptr::null()];
    let devnull = c"/dev/null";
    let their_fd = theirs.as_raw_fd();

    // Everything the children need exists now: between fork and exec only
    // async-signal-safe functions are called (the application may have
    // other threads holding locks).
    //
    // SAFETY: fork has no preconditions; both children below call only
    // async-signal-safe functions on values prepared above, and never
    // return into Rust code that could unwind or allocate.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(io::Error::last_os_error());
    }
    if child == 0 {
        // SAFETY: see above.
        unsafe {
            let grandchild = libc::fork();
            if grandchild != 0 {
                libc::_exit(if grandchild < 0 { 1 } else { 0 });
            }
            libc::setsid();
            // A setuid caller has the invoker's real ids; the engine and
            // the helpers it starts should be root through and through.
            let (uid, gid) = (libc::geteuid(), libc::getegid());
            libc::setresgid(gid, gid, gid);
            libc::setresuid(uid, uid, uid);
            if libc::dup2(their_fd, 0) < 0 {
                libc::_exit(127);
            }
            let null = libc::open(devnull.as_ptr(), libc::O_RDWR);
            if null >= 0 {
                libc::dup2(null, 1);
                libc::dup2(null, 2);
            }
            // Nothing else of the application's goes along.
            libc::syscall(libc::SYS_close_range, 3 as libc::c_uint, libc::c_uint::MAX, 0 as libc::c_uint);
            let mut all: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut all);
            libc::sigprocmask(libc::SIG_SETMASK, &all, ptr::null_mut());
            libc::execve(prog.as_ptr(), argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }

    // Reap the intermediate child; it exits at once.
    let mut status = 0;
    loop {
        // SAFETY: waitpid on our own child with a valid status pointer.
        let r = unsafe { libc::waitpid(child, &mut status, 0) };
        if r >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break;
        }
    }
    drop(theirs);
    Ok(ours)
}
