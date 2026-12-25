//! `getlogin()` as the calling process would see it.
//!
//! Modules put the result in their log lines ("session opened for user
//! alice(uid=1000) by LOGIN(uid=0)"). They run in the daemon, where
//! `getlogin()` would describe the daemon, so this computes what glibc's
//! `getlogin` returns in the caller: the name for the caller's audit login
//! id, or failing that the user that utmp records for the terminal on the
//! caller's standard input.

use std::path::Path;

use crate::host::Paths;
use crate::userdb;

/// Size of glibc's `struct utmp`. Where 32-bit programs share the file
/// (`__WORDSIZE_TIME64_COMPAT32`) and on 32-bit targets the time fields
/// are 32 bits wide.
pub(crate) const UTMP_RECORD: usize = if cfg!(any(
    target_pointer_width = "32",
    target_arch = "x86_64",
    target_arch = "powerpc64",
    target_arch = "s390x",
    target_arch = "sparc64",
    target_arch = "mips64",
)) {
    384
} else {
    400
};

const UT_TYPE: usize = 0;
const UT_LINE: std::ops::Range<usize> = 8..40;
const UT_USER: std::ops::Range<usize> = 44..76;
const LOGIN_PROCESS: i16 = 6;
const USER_PROCESS: i16 = 7;

/// A fixed-size, NUL-padded field.
fn field(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    &bytes[..end]
}

/// `getutline`: the user of the first login or user record for `line`.
pub(crate) fn utmp_user(utmp: &[u8], line: &[u8]) -> Option<String> {
    // utmp compares at most the width of the field (`strncmp`).
    let line = &line[..line.len().min(UT_LINE.len())];
    utmp.chunks_exact(UTMP_RECORD).find_map(|rec| {
        let ty = i16::from_ne_bytes([rec[UT_TYPE], rec[UT_TYPE + 1]]);
        let hit = (ty == LOGIN_PROCESS || ty == USER_PROCESS) && field(&rec[UT_LINE]) == line;
        hit.then(|| String::from_utf8_lossy(field(&rec[UT_USER])).into_owned())
    })
}

/// `__getlogin_r_loginuid`. `Err(())`: no answer here, look at utmp.
fn by_login_uid(paths: &Paths, proc_pid: &Path) -> Result<Option<String>, ()> {
    let text = std::fs::read_to_string(proc_pid.join("loginuid")).map_err(|_| ())?;
    let uid: u32 = text.trim_end_matches('\n').parse().map_err(|_| ())?;
    if uid == u32::MAX {
        // Unset. (glibc 2.39 and 2.44 both go on to utmp here.)
        return Err(());
    }
    userdb::getpwuid(paths, uid).map(|pw| Some(pw.name)).ok_or(())
}

/// `getlogin_fd0`: the terminal on standard input, looked up in utmp.
fn by_terminal(paths: &Paths, proc_pid: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::FileTypeExt;
    let fd0 = proc_pid.join("fd/0");
    // Without opening it: opening a terminal can have effects.
    if !std::fs::metadata(&fd0).ok()?.file_type().is_char_device() {
        return None;
    }
    let target = std::fs::read_link(&fd0).ok()?;
    let line = target.as_os_str().as_bytes().strip_prefix(b"/dev/")?;
    utmp_user(&std::fs::read(&paths.utmp).ok()?, line)
}

/// What `getlogin()` returns in process `pid`.
pub fn getlogin(paths: &Paths, pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let proc_pid = paths.proc.join(pid.to_string());
    match by_login_uid(paths, &proc_pid) {
        Ok(name) => name,
        Err(()) => by_terminal(paths, &proc_pid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(ty: i16, line: &str, user: &str) -> Vec<u8> {
        let mut rec = vec![0u8; UTMP_RECORD];
        rec[..2].copy_from_slice(&ty.to_ne_bytes());
        rec[UT_LINE.start..UT_LINE.start + line.len()].copy_from_slice(line.as_bytes());
        rec[UT_USER.start..UT_USER.start + user.len()].copy_from_slice(user.as_bytes());
        rec
    }

    #[test]
    fn utmp_lookup_is_getutline() {
        let mut utmp = record(8, "tty1", "dead"); // DEAD_PROCESS: skipped
        utmp.extend(record(LOGIN_PROCESS, "tty1", "LOGIN"));
        utmp.extend(record(USER_PROCESS, "pts/3", "alice"));
        utmp.extend(record(USER_PROCESS, "tty1", "later"));
        utmp.extend([0u8; 17]); // a torn record at the end is ignored
        assert_eq!(utmp_user(&utmp, b"tty1").as_deref(), Some("LOGIN"));
        assert_eq!(utmp_user(&utmp, b"pts/3").as_deref(), Some("alice"));
        assert_eq!(utmp_user(&utmp, b"null"), None);
        assert_eq!(utmp_user(&[], b"tty1"), None);
    }

    #[test]
    fn login_uid_wins_and_unset_falls_back() {
        let root = std::env::temp_dir().join(format!("oxipam-login-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let paths = Paths::under(&root);
        std::fs::create_dir_all(paths.passwd.parent().unwrap()).unwrap();
        std::fs::write(&paths.passwd, "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n").unwrap();
        let p = |pid: i32| paths.proc.join(pid.to_string());
        for pid in [7, 8, 9] {
            std::fs::create_dir_all(p(pid).join("fd")).unwrap();
        }
        std::fs::write(p(7).join("loginuid"), "1000").unwrap();
        std::fs::write(p(8).join("loginuid"), "4294967295").unwrap();
        std::fs::write(p(9).join("loginuid"), "4242").unwrap();
        // Standard input that is no terminal.
        std::fs::write(p(8).join("fd/0"), "").unwrap();
        assert_eq!(getlogin(&paths, 7).as_deref(), Some("alice"));
        assert_eq!(getlogin(&paths, 8), None);
        assert_eq!(getlogin(&paths, 9), None);
        assert_eq!(getlogin(&paths, 0), None);
        assert_eq!(getlogin(&paths, 12345), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}
