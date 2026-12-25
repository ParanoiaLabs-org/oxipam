//! The module host's sandbox: give up, before the first C module is
//! loaded, what this helper's modules have no use for.
//!
//! The daemon says on the command line what they need (`Needs` in the
//! engine). Four mechanisms, each covering what the others cannot:
//!
//! - **Landlock**: writing to files, except below the paths listed; sending
//!   signals to, and talking to abstract sockets of, processes outside.
//! - **A mount namespace** of its own in which the sockets of privileged
//!   services (D-Bus, systemd, container daemons, ...) are covered up. They
//!   take orders from anyone with uid 0, which would undo all the rest, and
//!   neither Landlock nor seccomp sees which socket is connected to.
//! - **Capabilities**, dropped for good.
//! - **seccomp**: system calls that no module needs, internet sockets and
//!   starting programs where not listed.
//!
//! Each step may be missing from a kernel or refused to a helper that is
//! not root. The helper then runs without that one: a login must not
//! depend on it. `oxipam-modhost --check ...` says what took effect.

use libc::{c_int, c_ulong, c_void};
use std::ffi::{CString, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::{mem, ptr};

/// The daemon's words, parsed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Grant {
    pub level: Level,
    pub net: bool,
    pub exec: bool,
    pub write: Vec<PathBuf>,
}

#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub enum Level {
    #[default]
    Listed,
    Wide,
    Open,
}

impl Grant {
    /// `None` for anything not understood: the helper then does not start.
    /// So a helper started by hand without arguments does nothing.
    pub fn parse(args: &[Vec<u8>]) -> Option<Grant> {
        let (first, rest) = args.split_first()?;
        let level = match first.as_slice() {
            b"open" => Level::Open,
            b"wide" => Level::Wide,
            b"listed" => Level::Listed,
            _ => return None,
        };
        let mut g = Grant { level, ..Grant::default() };
        for a in rest {
            match a.as_slice() {
                b"net" => g.net = true,
                b"exec" => g.exec = true,
                a => g.write.push(OsString::from_vec(a.strip_prefix(b"write=")?.to_vec()).into()),
            }
        }
        (level == Level::Listed || rest.is_empty()).then_some(g)
    }
}

/// What took effect.
#[derive(Debug, Default)]
pub struct Report {
    pub steps: Vec<(&'static str, bool)>,
}

impl Report {
    fn note(&mut self, what: &'static str, ok: bool) {
        self.steps.push((what, ok));
    }
}

/// Restrict this process and everything it starts. It has one thread.
pub fn enter(g: &Grant) -> Report {
    let mut r = Report::default();
    if g.level == Level::Open {
        return r;
    }
    if g.level == Level::Listed {
        // SAFETY: integer arguments. A setuid program would be a way to
        // get back what is dropped here.
        r.note("no new privileges", unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0);
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: a valid rlimit. Passwords do not belong in core files.
        r.note("no core files", unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) } == 0);
        r.note("privileged sockets hidden", hide_sockets());
        r.note("writing only where listed", landlock(&g.write));
    }
    let keep = if g.level == Level::Listed { LISTED_CAPS } else { !NEVER_CAPS };
    // The filter goes in while the right to install it is still there, and
    // does not touch the calls that drop capabilities.
    r.note("system calls", seccomp(&filter(g)));
    r.note("capabilities", drop_caps(keep));
    r
}

// ---- capabilities ---------------------------------------------------------

const fn caps(list: &[u32]) -> u64 {
    let mut m = 0;
    let mut i = 0;
    while i < list.len() {
        m |= 1 << list[i];
        i += 1;
    }
    m
}

/// CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, FSETID, SETGID, SETUID and
/// AUDIT_WRITE: read and replace the password files, act on files as the
/// user, write audit records.
const LISTED_CAPS: u64 = caps(&[0, 1, 2, 3, 4, 6, 7, 29]);
/// SYS_MODULE, SYS_RAWIO, SYS_PTRACE, SYS_BOOT, SYS_TIME, MAC_OVERRIDE, MAC_ADMIN,
/// SYSLOG, PERFMON, BPF, CHECKPOINT_RESTORE.
const NEVER_CAPS: u64 = caps(&[16, 17, 19, 22, 25, 32, 33, 34, 38, 39, 40]);

fn drop_caps(keep: u64) -> bool {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION_3: u32 = 0x2008_0522;
    let mut ok = true;
    for cap in 0..64 {
        // SAFETY: integer arguments; a number past the last one is refused.
        unsafe {
            if keep & (1 << cap) == 0 && libc::prctl(libc::PR_CAPBSET_READ, cap as c_ulong, 0, 0, 0) == 1 {
                ok &= libc::prctl(libc::PR_CAPBSET_DROP, cap as c_ulong, 0, 0, 0) == 0;
            }
        }
    }
    let mut head = Header { version: VERSION_3, pid: 0 };
    let mut data = [Data::default(); 2];
    // SAFETY: header and data as capget(2) wants them for version 3. The
    // ambient set can only hold what is permitted and inheritable, so
    // clearing the latter clears it.
    unsafe {
        if libc::syscall(libc::SYS_capget, &mut head, data.as_mut_ptr()) != 0 {
            return false;
        }
        for (i, d) in data.iter_mut().enumerate() {
            let k = (keep >> (32 * i)) as u32;
            d.permitted &= k;
            d.effective &= k;
            d.inheritable = 0;
        }
        ok & (libc::syscall(libc::SYS_capset, &mut head, data.as_ptr()) == 0)
    }
}

// ---- sockets of privileged services -----------------------------------------

/// Sockets that user lookups and logging go through.
const NEEDED_SOCKETS: &[&str] = &[
    "/run/nscd/", "/run/nslcd/", "/run/samba/winbindd/", "/run/winbindd/", "/run/systemd/journal/",
    "/run/systemd/resolve/", "/run/systemd/userdb/",
];
/// Where else than below /run such sockets live.
const OTHER_SOCKETS: &[&str] = &["/nix/var/nix/daemon-socket/socket", "/tmp/.X11-unix"];

fn cpath(p: &Path) -> Option<CString> {
    CString::new(p.as_os_str().as_bytes()).ok()
}

fn hide_sockets() -> bool {
    // SAFETY: plain system calls; the strings are static and terminated.
    let own = unsafe {
        libc::unshare(libc::CLONE_NEWNS) == 0
            // What is mounted outside later still shows up here; what is
            // mounted here stays here.
            && libc::mount(ptr::null(), c"/".as_ptr(), ptr::null(), libc::MS_REC | libc::MS_SLAVE, ptr::null()) == 0
    };
    if !own {
        return false;
    }
    let mut ok = true;
    let mut left = 20_000;
    let mut cover = |p: &Path| {
        let Some(target) = cpath(p) else { return };
        // SAFETY: terminated strings. A socket that has just gone away
        // needs no cover.
        unsafe {
            if libc::mount(c"/dev/null".as_ptr(), target.as_ptr(), ptr::null(), libc::MS_BIND, ptr::null()) != 0 {
                ok &= *libc::__errno_location() == libc::ENOENT;
            }
        }
    };
    walk(Path::new("/run"), 6, &mut left, &mut cover);
    for p in OTHER_SOCKETS {
        let p = Path::new(p);
        if p.is_dir() {
            walk(p, 1, &mut left, &mut cover);
        } else if p.exists() {
            cover(p);
        }
    }
    ok && left > 0
}

fn walk(dir: &Path, depth: u32, left: &mut u32, found: &mut dyn FnMut(&Path)) {
    use std::os::unix::fs::FileTypeExt;
    // Users' own services do not run as root.
    if dir == Path::new("/run/user") {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        *left = left.saturating_sub(1);
        let Ok(t) = e.file_type() else { continue };
        let p = e.path();
        if t.is_socket() && !NEEDED_SOCKETS.iter().any(|n| p.as_os_str().as_bytes().starts_with(n.as_bytes())) {
            found(&p);
        } else if t.is_dir() && depth > 0 && *left > 0 {
            walk(&p, depth - 1, left, found);
        }
    }
}

// ---- Landlock -----------------------------------------------------------------

const WRITE_FILE: u64 = 1 << 1;
const TRUNCATE: u64 = 1 << 14;
/// REMOVE_DIR, REMOVE_FILE, MAKE_CHAR, MAKE_DIR, MAKE_REG, MAKE_SOCK,
/// MAKE_FIFO, MAKE_BLOCK, MAKE_SYM, REFER: these only mean something for
/// directories.
const IN_DIRECTORY: u64 = 0x3ff << 4;

fn landlock(write: &[PathBuf]) -> bool {
    #[repr(C)]
    #[derive(Default)]
    struct Ruleset {
        access_fs: u64,
        access_net: u64,
        scoped: u64,
    }
    #[repr(C, packed)]
    struct PathRule {
        allowed: u64,
        parent: i32,
    }
    // SAFETY: asks for the version; no pointers.
    let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, ptr::null::<c_void>(), 0, 1) };
    if abi < 1 {
        return false;
    }
    let mut fs = WRITE_FILE | IN_DIRECTORY | TRUNCATE;
    if abi < 3 {
        fs &= !TRUNCATE;
    }
    if abi < 2 {
        // REFER: without it nothing can be linked or renamed across
        // directories, listed or not.
        fs &= !(1 << 13);
    }
    let set = Ruleset { access_fs: fs, access_net: 0, scoped: if abi >= 6 { 3 } else { 0 } };
    let size = match abi {
        1..=3 => 8,
        4..=5 => 16,
        _ => mem::size_of::<Ruleset>(),
    };
    // SAFETY: a ruleset of the size this kernel version knows.
    let ruleset = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &set, size, 0) } as c_int;
    if ruleset < 0 {
        return false;
    }
    let mut ok = true;
    let sinks = ["/dev/null", "/dev/zero", "/dev/full"].map(PathBuf::from);
    for p in write.iter().chain(&sinks) {
        // A directory that is not there yet has to be made by the module,
        // which needs the right to do so in the one above.
        let Some((fd, dir)) = p.ancestors().filter(|a| a.parent().is_some()).find_map(open_path) else { continue };
        let rule = PathRule { allowed: if dir { fs } else { fs & !IN_DIRECTORY }, parent: fd };
        const RULE_PATH_BENEATH: c_int = 1;
        // SAFETY: a valid rule; `fd` is ours to close.
        unsafe {
            ok &= libc::syscall(libc::SYS_landlock_add_rule, ruleset, RULE_PATH_BENEATH, &rule, 0) == 0;
            libc::close(fd);
        }
    }
    // SAFETY: `ruleset` is ours.
    unsafe {
        ok &= libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0) == 0;
        libc::close(ruleset);
    }
    ok
}

/// An `O_PATH` descriptor, and whether it is a directory.
fn open_path(p: &Path) -> Option<(c_int, bool)> {
    let c = cpath(p)?;
    // SAFETY: a terminated string and a stat buffer.
    unsafe {
        let fd = libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
        if fd < 0 {
            return None;
        }
        let mut st: libc::stat = mem::zeroed();
        if libc::fstat(fd, &mut st) != 0 {
            libc::close(fd);
            return None;
        }
        Some((fd, st.st_mode & libc::S_IFMT == libc::S_IFDIR))
    }
}

// ---- seccomp --------------------------------------------------------------------

/// Calls that change the kernel or look into other processes: never.
const NEVER: &[libc::c_long] = &[
    libc::SYS_kexec_load,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_acct,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_pidfd_getfd,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_settimeofday,
    libc::SYS_clock_settime,
    libc::SYS_open_by_handle_at,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_iopl,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_ioperm,
];

/// Calls that would get around the rest of the sandbox, or change what the
/// helper runs in. No module on the list makes them.
const NOT_LISTED: &[libc::c_long] = &[
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_sethostname,
    libc::SYS_setdomainname,
    libc::SYS_quotactl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    libc::SYS_personality,
    // Opens sockets and files without the calls that are looked at here.
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
];

const LD: u16 = 0x20;
const JEQ: u16 = 0x15;
const JGE: u16 = 0x35;
const JSET: u16 = 0x45;
const RET: u16 = 0x06;
const ALLOW: u32 = 0x7fff_0000;
const ERRNO: u32 = 0x0005_0000;
/// Offsets in `struct seccomp_data`.
const NR: u32 = 0;
const ARCH: u32 = 4;
const ARG0: u32 = 16;

#[cfg(target_arch = "x86_64")]
const THIS_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const THIS_ARCH: u32 = 0xc000_00b7;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const THIS_ARCH: u32 = 0;

fn op(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt: 0, jf: 0, k }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// The filter program. Both architectures are little endian, so the low
/// half of an argument is at its offset.
fn filter(g: &Grant) -> Vec<libc::sock_filter> {
    let refuse = |e: c_int| op(RET, ERRNO | e as u32);
    let mut f = vec![
        // Numbers mean something else in another architecture's calls
        // (32-bit programs): none of those.
        op(LD, ARCH),
        jump(JEQ, THIS_ARCH, 1, 0),
        refuse(libc::ENOSYS),
        op(LD, NR),
        // x32, and nothing on arm64.
        jump(JGE, 0x4000_0000, 0, 1),
        refuse(libc::ENOSYS),
    ];
    let mut deny = |nr: libc::c_long, e: c_int| f.extend([jump(JEQ, nr as u32, 0, 1), refuse(e)]);
    NEVER.iter().for_each(|nr| deny(*nr, libc::EPERM));
    // kexec_file_load has this number on both.
    deny(if cfg!(target_arch = "x86_64") { 320 } else { 294 }, libc::EPERM);
    if g.level == Level::Listed {
        NOT_LISTED.iter().for_each(|nr| deny(*nr, libc::EPERM));
        // Its flags are in memory, out of a filter's sight. glibc uses
        // clone when this one is not there.
        deny(libc::SYS_clone3, libc::ENOSYS);
        if !g.exec {
            deny(libc::SYS_execve, libc::EPERM);
            deny(libc::SYS_execveat, libc::EPERM);
        }
        const NEW_NAMESPACES: u32 = 0x7e02_0000;
        f.extend([
            jump(JEQ, libc::SYS_clone as u32, 0, 4),
            op(LD, ARG0),
            jump(JSET, NEW_NAMESPACES, 0, 1),
            refuse(libc::EPERM),
            op(RET, ALLOW),
        ]);
        if !g.net {
            f.extend([
                jump(JEQ, libc::SYS_socket as u32, 0, 5),
                op(LD, ARG0),
                jump(JEQ, libc::AF_UNIX as u32, 2, 0),
                // Audit records, and glibc asking for its addresses.
                jump(JEQ, libc::AF_NETLINK as u32, 1, 0),
                refuse(libc::EAFNOSUPPORT),
                op(RET, ALLOW),
            ]);
        }
    }
    f.push(op(RET, ALLOW));
    f
}

fn seccomp(program: &[libc::sock_filter]) -> bool {
    if THIS_ARCH == 0 {
        return false;
    }
    let prog = libc::sock_fprog { len: program.len() as u16, filter: program.as_ptr().cast_mut() };
    // SAFETY: a program that outlives the call; the kernel copies it.
    unsafe { libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &prog) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(words: &[&str]) -> Option<Grant> {
        Grant::parse(&words.iter().map(|w| w.as_bytes().to_vec()).collect::<Vec<_>>())
    }

    #[test]
    fn only_known_words() {
        assert_eq!(parse(&["open"]).unwrap().level, Level::Open);
        let g = parse(&["listed", "exec", "write=/etc", "write=/run/x y"]).unwrap();
        assert!(g.exec && !g.net);
        assert_eq!(g.write, [PathBuf::from("/etc"), PathBuf::from("/run/x y")]);
        for bad in [&[][..], &["opne"], &["listed", "nett"], &["wide", "net"], &["net"]] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    /// Run a filter as the kernel would.
    fn verdict(f: &[libc::sock_filter], arch: u32, nr: u32, arg0: u32) -> u32 {
        let (mut pc, mut a) = (0, 0);
        loop {
            let i = &f[pc];
            pc += 1;
            let taken = match i.code {
                LD => {
                    a = match i.k {
                        NR => nr,
                        ARCH => arch,
                        ARG0 => arg0,
                        other => panic!("offset {other}"),
                    };
                    continue;
                }
                RET => return i.k,
                JEQ => a == i.k,
                JGE => a >= i.k,
                JSET => a & i.k != 0,
                other => panic!("code {other}"),
            };
            pc += usize::from(if taken { i.jt } else { i.jf });
        }
    }

    #[test]
    fn the_filter_refuses_what_it_should() {
        let refused = |e: c_int| ERRNO | e as u32;
        let ask = |g: &Grant, nr: libc::c_long, arg: c_int| verdict(&filter(g), THIS_ARCH, nr as u32, arg as u32);
        let least = Grant::default();
        let some = Grant { net: true, exec: true, ..Grant::default() };
        let wide = Grant { level: Level::Wide, ..Grant::default() };
        for g in [&least, &some, &wide] {
            for nr in NEVER {
                assert_eq!(ask(g, *nr, 0), refused(libc::EPERM));
            }
            for nr in [libc::SYS_read, libc::SYS_openat, libc::SYS_capset, libc::SYS_setresuid, libc::SYS_exit_group] {
                assert_eq!(ask(g, nr, 0), ALLOW);
            }
            assert_eq!(ask(g, libc::SYS_socket, libc::AF_UNIX), ALLOW);
            assert_eq!(ask(g, libc::SYS_socket, libc::AF_NETLINK), ALLOW);
            assert_eq!(ask(g, libc::SYS_clone, libc::SIGCHLD), ALLOW);
            assert_eq!(verdict(&filter(g), 0x4000_0003, libc::SYS_read as u32, 0), refused(libc::ENOSYS));
            assert_eq!(verdict(&filter(g), THIS_ARCH, 0x4000_0000, 0), refused(libc::ENOSYS));
        }
        for nr in NOT_LISTED {
            assert_eq!(ask(&least, *nr, 0), refused(libc::EPERM));
            assert_eq!(ask(&wide, *nr, 0), ALLOW);
        }
        for g in [&least, &some] {
            assert_eq!(ask(g, libc::SYS_clone, libc::CLONE_NEWUSER | libc::SIGCHLD), refused(libc::EPERM));
            assert_eq!(ask(g, libc::SYS_clone3, 0), refused(libc::ENOSYS));
        }
        for family in [libc::AF_INET, libc::AF_INET6, libc::AF_PACKET, libc::AF_VSOCK] {
            assert_eq!(ask(&least, libc::SYS_socket, family), refused(libc::EAFNOSUPPORT));
            assert_eq!(ask(&some, libc::SYS_socket, family), ALLOW);
        }
        for nr in [libc::SYS_execve, libc::SYS_execveat] {
            assert_eq!(ask(&least, nr, 0), refused(libc::EPERM));
            assert_eq!(ask(&some, nr, 0), ALLOW);
            assert_eq!(ask(&wide, nr, 0), ALLOW);
        }
        assert!(filter(&least).len() < 4096);
    }
}
