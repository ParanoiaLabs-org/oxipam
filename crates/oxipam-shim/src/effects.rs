//! Applying process effects: the only things the daemon can make this
//! process do to itself. Each arm is a fixed sequence of system calls on
//! the caller's own process with values from a closed enum.
//!
//! The daemon asks in the middle of a stack call, at the point where a C
//! module would have made the same system call, and gets the `errno` back.

use oxipam_proto::wire::{
    Effect, KEYRING_FORCE, KEYRING_GID_FAILED, KEYRING_NONE, KEYRING_NOTE_ONLY, KEYRING_REVOKE, KEYRING_SESSION,
    KEYRING_UID_FAILED, LOGINUID_NONE, LOGINUID_WRITING,
};

/// One result per effect: 0 or the `errno` of the first failing call.
pub fn apply(effects: &[Effect], keyring: &mut Keyring) -> Vec<u32> {
    effects
        .iter()
        .map(|e| match apply_one(e, keyring) {
            Ok(()) => 0,
            Err(errno) => {
                if !answers_for_itself(e) {
                    crate::log_err(&format!("could not apply {e:?}: errno {errno}"));
                }
                errno
            }
        })
        .collect()
}

/// Effects whose every result goes to the module that asked and is no
/// failure of this library's to report. What to make of the result, and
/// what to log, is the module's business: the C modules log nothing at
/// these points, or lines of their own.
fn answers_for_itself(e: &Effect) -> bool {
    matches!(
        e,
        Effect::JoinSessionKeyring { .. }
            | Effect::RevokeSessionKeyring { .. }
            | Effect::SetLoginUid { .. }
            | Effect::RequireAuditd
    )
}

fn errno() -> u32 {
    std::io::Error::last_os_error().raw_os_error().map_or(libc::EIO as u32, |e| e as u32)
}

fn check(ok: bool) -> Result<(), u32> {
    if ok { Ok(()) } else { Err(errno()) }
}

fn apply_one(e: &Effect, keyring: &mut Keyring) -> Result<(), u32> {
    match e {
        Effect::SetRlimit { resource, soft, hard } => {
            let lim = libc::rlimit { rlim_cur: *soft as libc::rlim_t, rlim_max: *hard as libc::rlim_t };
            // SAFETY: plain setrlimit on a valid struct; a bad resource
            // number makes the kernel return EINVAL.
            check(unsafe { libc::setrlimit(*resource as _, &lim) == 0 })
        }
        Effect::SetPriority { nice } => {
            // SAFETY: setpriority has no memory-safety preconditions.
            check(unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, *nice as i32) == 0 })
        }
        Effect::SetUmask { mode } => {
            // SAFETY: umask cannot fail and takes a plain integer.
            unsafe { libc::umask((*mode & 0o777) as libc::mode_t) };
            Ok(())
        }
        Effect::SetLoginUid { uid } => set_loginuid(*uid),
        Effect::SetGroups { gids } => {
            let gids: Vec<libc::gid_t> = gids.clone();
            // SAFETY: pointer and length describe a live Vec.
            check(unsafe { libc::setgroups(gids.len(), gids.as_ptr()) == 0 })
        }
        Effect::JoinSessionKeyring { uid, gid, flags } => keyring.join(*uid, *gid, *flags),
        Effect::RevokeSessionKeyring { flags } => keyring.revoke(*flags),
        // Descriptor passing is not on the wire yet.
        Effect::HoldFd { .. } => Err(libc::ENOSYS as u32),
        Effect::NoNewPrivs => {
            // SAFETY: prctl with integer arguments only.
            check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0) == 0 })
        }
        Effect::SetAmbientCaps { mask } => set_ambient_caps(*mask),
        Effect::ReleaseLogindSession { id } => oxipam_client::logind::release_session(id),
        Effect::RequireAuditd => match oxipam_client::audit::require_auditd() {
            0 => Ok(()),
            errno => Err(errno),
        },
    }
}

/// A key's serial number (`key_serial_t`).
type KeySerial = i32;

/// What this handle knows about the session keyring that pam_keyinit asked
/// for. Part of the handle, so a forked child has its own copy, as it has
/// its own copy of the C module's memory.
#[derive(Clone, Copy, Debug, Default)]
pub struct Keyring {
    /// The keyring made for this handle and not revoked since; 0: none.
    made: KeySerial,
    /// Sessions opened less sessions closed. Negative when more were
    /// closed than opened: the C module counts that way too, and the next
    /// sessions opened only bring the count back up.
    sessions: i32,
    /// Some call that set a keyring up, or tried to, had `revoke`. That
    /// holds from then on, for keyrings made later too and whatever the
    /// arguments of the call that ends them.
    revoke: bool,
}

impl Keyring {
    fn join(&mut self, uid: u32, gid: u32, flags: u32) -> Result<(), u32> {
        if flags & KEYRING_REVOKE != 0 {
            self.revoke = true;
        }
        if flags & KEYRING_SESSION != 0 {
            self.sessions = self.sessions.saturating_add(1);
        }
        // A keyring this handle made stays, whoever the user is now and
        // with or without `force`.
        if flags & KEYRING_NOTE_ONLY != 0 || self.made != 0 {
            return Ok(());
        }
        let force = flags & KEYRING_FORCE != 0;
        let (made, result) = as_user(uid, gid, || new_session_keyring(force)).map_err(|e| match e {
            NotUser::Gid(errno) => errno | KEYRING_GID_FAILED,
            NotUser::Uid(errno) => errno | KEYRING_UID_FAILED,
        })?;
        if let Some(id) = made {
            self.made = id;
        }
        result
    }

    fn revoke(&mut self, flags: u32) -> Result<(), u32> {
        if flags & KEYRING_SESSION != 0 {
            self.sessions = self.sessions.saturating_sub(1);
            if self.sessions > 0 {
                return Err(KEYRING_NONE);
            }
        }
        if self.made == 0 || !self.revoke {
            return Err(KEYRING_NONE);
        }
        // Forgotten whether or not the kernel revokes it: the next call
        // that sets up makes a new one either way.
        let id = std::mem::take(&mut self.made);
        keyctl(libc::KEYCTL_REVOKE, id as libc::c_long, 0).map(drop)
    }
}

/// `keyctl(2)` with up to two arguments, all integers here.
fn keyctl(operation: u32, a: libc::c_long, b: libc::c_long) -> Result<KeySerial, u32> {
    // SAFETY: the operations used in this file take key serial numbers, a
    // flag or a NULL name; the kernel is handed no memory of ours.
    let r = unsafe { libc::syscall(libc::SYS_keyctl, operation as libc::c_long, a, b) };
    if r < 0 { Err(errno()) } else { Ok(r as KeySerial) }
}

/// The serial number of one of the caller's special keyrings, without
/// having the kernel make a new one.
fn keyring_id(special: i32) -> Result<KeySerial, u32> {
    keyctl(libc::KEYCTL_GET_KEYRING_ID, special as libc::c_long, 0)
}

/// Put the calling thread into a new session keyring with a link to the
/// user keyring, unless (without `force`) it has a session keyring that is
/// not the user's default one. Run under the user's ids: the kernel makes
/// the new keyring theirs and takes "the user" from them.
///
/// Returns the keyring that was made, if one was, and how it went. Both
/// can be there: a keyring was made and linking the user keyring into it
/// failed. It is this handle's to revoke all the same.
fn new_session_keyring(force: bool) -> (Option<KeySerial>, Result<(), u32>) {
    if !force {
        let own = match keyring_id(libc::KEY_SPEC_SESSION_KEYRING) {
            Ok(id) => id,
            // A kernel without keys: nothing to do.
            Err(e) if e == libc::ENOSYS as u32 => return (None, Ok(())),
            Err(e) => return (None, Err(e)),
        };
        match keyring_id(libc::KEY_SPEC_USER_SESSION_KEYRING) {
            // A session keyring of its own already.
            Ok(default) if default != own => return (None, Ok(())),
            Ok(_) => {}
            Err(e) => return (None, Err(e)),
        }
    }
    // No name: an anonymous keyring, which the kernel calls "_ses".
    let made = match keyctl(libc::KEYCTL_JOIN_SESSION_KEYRING, 0, 0) {
        Ok(id) => id,
        Err(e) => return (None, Err(e)),
    };
    let linked = keyctl(
        libc::KEYCTL_LINK,
        libc::KEY_SPEC_USER_KEYRING as libc::c_long,
        libc::KEY_SPEC_SESSION_KEYRING as libc::c_long,
    );
    (Some(made), linked.map(drop))
}

// The system calls themselves, which change the calling thread only. The C
// library's functions would change every thread of the application. On
// 32-bit x86 and ARM the plain numbers are the calls with 16-bit ids.
#[cfg(not(any(target_arch = "x86", target_arch = "arm")))]
use libc::{SYS_setresgid, SYS_setresuid};
#[cfg(any(target_arch = "x86", target_arch = "arm"))]
use libc::{SYS_setresgid32 as SYS_setresgid, SYS_setresuid32 as SYS_setresuid};

const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;

/// Set the real uid of the calling thread and nothing else.
fn set_real_uid(uid: u32) -> Result<(), u32> {
    let keep = -1 as libc::c_long;
    // SAFETY: setresuid takes three integers; -1 leaves an id as it is.
    check(unsafe { libc::syscall(SYS_setresuid, uid as libc::c_long, keep, keep) == 0 })
}

/// Set the real gid of the calling thread and nothing else.
fn set_real_gid(gid: u32) -> Result<(), u32> {
    let keep = -1 as libc::c_long;
    // SAFETY: setresgid takes three integers; -1 leaves an id as it is.
    check(unsafe { libc::syscall(SYS_setresgid, gid as libc::c_long, keep, keep) == 0 })
}

/// The real, effective and saved uid of the calling thread.
fn uids() -> [u32; 3] {
    let (mut r, mut e, mut s) = (0, 0, 0);
    // SAFETY: three valid places for the three ids; cannot fail then.
    unsafe { libc::getresuid(&mut r, &mut e, &mut s) };
    [r, e, s]
}

/// The real, effective and saved gid of the calling thread.
fn gids() -> [u32; 3] {
    let (mut r, mut e, mut s) = (0, 0, 0);
    // SAFETY: three valid places for the three ids; cannot fail then.
    unsafe { libc::getresgid(&mut r, &mut e, &mut s) };
    [r, e, s]
}

/// Whether the calling thread has this capability in effect.
fn has_capability(cap: u32) -> bool {
    let mut hdr = CapHeader { version: CAP_V3, pid: 0 };
    let mut data = [CapData::default(); 2];
    // SAFETY: header and a two-element data array, as version 3 requires.
    let ok = unsafe { libc::syscall(libc::SYS_capget, &mut hdr as *mut CapHeader, data.as_mut_ptr()) == 0 };
    ok && data[(cap / 32) as usize].effective & (1 << (cap % 32)) != 0
}

/// Whether a thread with real, effective and saved id `ids` can take
/// another real id for a while and is certain to get its own back.
///
/// The kernel lets a thread set its real id to its effective or saved one
/// without asking for anything, and those two are not touched here. Any
/// other thread needs the capability, before and after.
fn can_borrow_real_id(ids: [u32; 3], capable: bool) -> bool {
    let [real, effective, saved] = ids;
    real == effective || real == saved || capable
}

/// Puts the real ids of the calling thread back when dropped.
struct RealIds {
    uid: Option<u32>,
    gid: Option<u32>,
}

impl Drop for RealIds {
    fn drop(&mut self) {
        let uid = self.uid.take().map_or(Ok(()), set_real_uid);
        let gid = self.gid.take().map_or(Ok(()), set_real_gid);
        if uid.is_err() || gid.is_err() {
            // The checks made before the ids were changed rule this out.
            // If it happens all the same, the application would go on
            // under ids it never asked for; like the C library when one
            // thread fails to follow a change of ids, stop here.
            crate::log_at(libc::LOG_CRIT, "PAM (oxipam) could not take back the ids of this thread; aborting");
            std::process::abort();
        }
    }
}

/// Which of the user's ids the thread could not take, with the `errno`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NotUser {
    Gid(u32),
    Uid(u32),
}

/// Run `f` with the real uid and gid of the calling thread set to `uid`
/// and `gid`, and set them back whatever `f` did.
///
/// The kernel makes a new session keyring the property of the real ids of
/// the thread that joins it, and "the user" in "user keyring" and "user
/// session keyring" is the real uid too. The effective and saved ids stay
/// as they are: nothing here needs them, and leaving them alone leaves the
/// thread's capabilities, its dumpable flag and its parent-death signal
/// alone as well. No other thread sees any of it.
///
/// `Err`: the ids could not be had; `f` has not run then. The gid comes
/// first, as in the C module, whose log line names the id that failed.
fn as_user<T>(uid: u32, gid: u32, f: impl FnOnce() -> T) -> Result<T, NotUser> {
    const EPERM: u32 = libc::EPERM as u32;
    // To the kernel -1 is "leave this id as it is", not an id.
    if gid == u32::MAX {
        return Err(NotUser::Gid(libc::EINVAL as u32));
    }
    if uid == u32::MAX {
        return Err(NotUser::Uid(libc::EINVAL as u32));
    }
    let mut back = RealIds { uid: None, gid: None };

    let ours = gids();
    if gid != ours[0] {
        if !can_borrow_real_id(ours, has_capability(CAP_SETGID)) {
            return Err(NotUser::Gid(EPERM));
        }
        set_real_gid(gid).map_err(NotUser::Gid)?;
        back.gid = Some(ours[0]);
    }
    // From here on a failure drops `back`, which restores the gid.
    let ours = uids();
    if uid != ours[0] {
        // A thread whose only root id is the real one would lose its
        // capabilities for good by giving it away.
        let only_real_is_root = ours[0] == 0 && ours[1] != 0 && ours[2] != 0;
        if only_real_is_root || !can_borrow_real_id(ours, has_capability(CAP_SETUID)) {
            return Err(NotUser::Uid(EPERM));
        }
        set_real_uid(uid).map_err(NotUser::Uid)?;
        back.uid = Some(ours[0]);
    }
    let out = f();
    drop(back);
    Ok(out)
}

/// The initial user namespace maps every id to itself in one line
/// (`user_namespaces(7)`); any other map is a user namespace's.
fn is_initial_id_map(map: &str) -> bool {
    let mut lines = map.lines();
    let first: Vec<&str> = lines.next().unwrap_or("").split_whitespace().collect();
    first == ["0", "0", "4294967295"] && lines.next().is_none()
}

/// Whether this process is in a user namespace of its own. If that cannot
/// be found out it is taken not to be, which leaves an error an error.
fn in_user_namespace() -> bool {
    std::fs::read_to_string("/proc/self/uid_map").is_ok_and(|map| !is_initial_id_map(&map))
}

/// Make `uid` the audit login uid of this process, unless it is already.
///
/// In the order the C module is seen to go: open the file for reading and
/// writing, which already fails for a process that may not write it; look
/// at the value, because every write starts a new audit session and a
/// kernel told to keep login uids fixed refuses even a write of the value
/// that is there; then write.
///
/// In a user namespace nothing that goes wrong counts: the kernel does
/// not let a process there change a login uid once it is set, and a
/// container's login should not fail over the host's bookkeeping.
fn set_loginuid(uid: u32) -> Result<(), u32> {
    use std::os::unix::fs::FileExt;
    const PATH: &str = "/proc/self/loginuid";
    let failed = |e: std::io::Error, step: u32| {
        if in_user_namespace() {
            LOGINUID_NONE
        } else {
            e.raw_os_error().map_or(libc::EIO as u32, |n| n as u32) | step
        }
    };

    let file = match std::fs::OpenOptions::new().read(true).write(true).open(PATH) {
        Ok(file) => file,
        // A kernel without audit keeps no login uids.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(LOGINUID_NONE),
        Err(e) => return Err(failed(e, 0)),
    };
    let mut now = [0u8; 24];
    let current = match file.read_at(&mut now, 0) {
        Ok(n) => std::str::from_utf8(&now[..n]).ok().and_then(|text| text.trim().parse::<u32>().ok()),
        Err(_) => None,
    };
    if current == Some(uid) {
        return Ok(());
    }
    // In one piece and at the start: the kernel takes nothing else.
    let text = uid.to_string();
    match file.write_at(text.as_bytes(), 0) {
        Ok(n) if n == text.len() => Ok(()),
        Ok(_) => Err(failed(std::io::ErrorKind::WriteZero.into(), LOGINUID_WRITING)),
        Err(e) => Err(failed(e, LOGINUID_WRITING)),
    }
}

/// `struct __user_cap_header_struct` and two `__user_cap_data_struct`
/// (capability version 3).
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const CAP_V3: u32 = 0x2008_0522;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_IS_SET: libc::c_ulong = 1;
const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;
const PR_CAP_AMBIENT_LOWER: libc::c_ulong = 3;

fn cap_last_cap() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|n| *n < 64)
        .unwrap_or(40)
}

/// systemd's `capability_ambient_set_apply(set, also_inherit = true)`, as
/// pam_systemd calls it: drop from the request what the bounding set
/// lacks, make the rest the inheritable set, then raise exactly those in
/// the ambient set and lower every other ambient capability.
fn set_ambient_caps(mut set: u64) -> Result<(), u32> {
    let last = cap_last_cap();
    for i in 0..=last {
        if set & (1 << i) == 0 {
            continue;
        }
        // SAFETY: prctl with integer arguments only.
        let r = unsafe { libc::prctl(libc::PR_CAPBSET_READ, i as libc::c_ulong, 0, 0, 0) };
        if r < 0 {
            return Err(errno());
        }
        if r != 1 {
            set &= !(1 << i);
        }
    }

    let mut hdr = CapHeader { version: CAP_V3, pid: 0 };
    let mut data = [CapData::default(); 2];
    // SAFETY: header and a two-element data array, as version 3 requires.
    check(unsafe { libc::syscall(libc::SYS_capget, &mut hdr as *mut CapHeader, data.as_mut_ptr()) == 0 })?;
    data[0].inheritable = set as u32;
    data[1].inheritable = (set >> 32) as u32;
    hdr = CapHeader { version: CAP_V3, pid: 0 };
    // SAFETY: as above; capset only reads the arrays.
    check(unsafe { libc::syscall(libc::SYS_capset, &mut hdr as *mut CapHeader, data.as_ptr()) == 0 })?;

    for i in 0..=last {
        let cap = i as libc::c_ulong;
        if set & (1 << i) != 0 {
            // SAFETY: prctl with integer arguments only.
            check(unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0) == 0 })?;
        } else {
            // SAFETY: as above.
            let r = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, cap, 0, 0) };
            if r < 0 {
                return Err(errno());
            }
            if r > 0 {
                // SAFETY: as above.
                check(unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, cap, 0, 0) == 0 })?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_maps() {
        assert!(is_initial_id_map("         0          0 4294967295\n"));
        assert!(is_initial_id_map("0 0 4294967295"));
        assert!(!is_initial_id_map("         0       1000          1\n"));
        assert!(!is_initial_id_map("         0          0 4294967295\n      1000       1000          1\n"));
        assert!(!is_initial_id_map("         0     100000      65536\n"));
        assert!(!is_initial_id_map(""));
    }

    #[test]
    fn borrowing_a_real_id() {
        // Root, and a set-uid root program: the capability.
        assert!(can_borrow_real_id([0, 0, 0], true));
        assert!(can_borrow_real_id([1000, 0, 0], true));
        // An ordinary process gets its real id back from the other two.
        assert!(can_borrow_real_id([1000, 1000, 1000], false));
        assert!(can_borrow_real_id([1000, 61000, 1000], false));
        // This one would not.
        assert!(!can_borrow_real_id([1000, 61000, 61000], false));
    }

    #[test]
    fn sessions_are_counted_and_revoke_is_remembered() {
        // Nothing here reaches the kernel: no keyring is ever made.
        let mut k = Keyring::default();
        let note = |k: &mut Keyring, flags| k.join(0, 0, flags | KEYRING_NOTE_ONLY);

        // Closing with nothing open, twice; the count goes below zero.
        assert_eq!(k.revoke(KEYRING_SESSION), Err(KEYRING_NONE));
        assert_eq!(k.revoke(KEYRING_SESSION), Err(KEYRING_NONE));
        assert_eq!(k.sessions, -2);
        assert_eq!(note(&mut k, KEYRING_SESSION), Ok(()));
        assert_eq!(note(&mut k, KEYRING_SESSION | KEYRING_FORCE), Ok(()));
        assert_eq!((k.sessions, k.revoke, k.made), (0, false, 0));

        // `revoke` once is `revoke` for good.
        assert_eq!(note(&mut k, KEYRING_REVOKE), Ok(()));
        assert_eq!(note(&mut k, KEYRING_SESSION), Ok(()));
        assert!(k.revoke);
        assert_eq!(k.sessions, 1);
        assert_eq!(k.revoke(0), Err(KEYRING_NONE));
        assert_eq!(k.sessions, 1);

        // A keyring that is there is kept, and the call still counts.
        k.made = 7;
        assert_eq!(k.join(1000, 1000, KEYRING_SESSION | KEYRING_FORCE), Ok(()));
        assert_eq!((k.sessions, k.made), (2, 7));
        // Only the last close gets as far as revoking.
        assert_eq!(k.revoke(KEYRING_SESSION), Err(KEYRING_NONE));
        assert_eq!((k.sessions, k.made), (1, 7));

        // Without `revoke` the keyring is neither revoked nor forgotten.
        let mut k = Keyring { made: 7, sessions: 1, revoke: false };
        assert_eq!(k.revoke(KEYRING_SESSION), Err(KEYRING_NONE));
        assert_eq!(k.revoke(0), Err(KEYRING_NONE));
        assert_eq!((k.sessions, k.made), (0, 7));
    }

    #[test]
    fn modules_that_log_for_themselves() {
        assert!(answers_for_itself(&Effect::JoinSessionKeyring { uid: 0, gid: 0, flags: 0 }));
        assert!(answers_for_itself(&Effect::RevokeSessionKeyring { flags: 0 }));
        assert!(answers_for_itself(&Effect::RequireAuditd));
        assert!(answers_for_itself(&Effect::SetLoginUid { uid: 0 }));
        assert!(!answers_for_itself(&Effect::SetUmask { mode: 0 }));
        assert!(!answers_for_itself(&Effect::NoNewPrivs));
    }

    #[test]
    fn acting_as_oneself_changes_nothing() {
        let (uid, gid) = (uids(), gids());
        assert_eq!(as_user(uid[0], gid[0], || 7), Ok(7));
        assert_eq!((uids(), gids()), (uid, gid));
        // "No id" is refused before anything is tried.
        assert_eq!(as_user(uid[0], u32::MAX, || 7), Err(NotUser::Gid(libc::EINVAL as u32)));
        assert_eq!(as_user(u32::MAX, gid[0], || 7), Err(NotUser::Uid(libc::EINVAL as u32)));
        assert_eq!((uids(), gids()), (uid, gid));
    }

    /// The real thing, where the test may: another user's ids for the
    /// length of a call, seen from inside and gone afterwards.
    #[test]
    fn borrowed_ids_are_given_back() {
        let (uid, gid) = (uids(), gids());
        if !(has_capability(CAP_SETUID) && has_capability(CAP_SETGID)) {
            return;
        }
        let (other_uid, other_gid) = (uid[0] ^ 1, gid[0] ^ 1);
        // In a user namespace the neighbouring ids may not exist.
        if let Ok(inside) = as_user(other_uid, other_gid, || (uids(), gids())) {
            assert_eq!(inside, ([other_uid, uid[1], uid[2]], [other_gid, gid[1], gid[2]]));
        }
        assert_eq!((uids(), gids()), (uid, gid));
    }
}
