//! Changing the account files: `/etc/passwd`, `/etc/shadow` and
//! pam_unix's own list of old passwords.
//!
//! Three rules, kept by construction:
//!
//! * **Only under the lock.** Every function that writes takes a
//!   [`&Lock`](Lock), and the only way to have one is to hold the lock that
//!   `lckpwdf(3)` takes, which `useradd`, `chpasswd`, `vipw` and Linux-PAM
//!   take too.
//! * **All or nothing.** The new contents go to a new file next to the old
//!   one, are flushed to disk, and then take the old one's name in one
//!   step. Whatever happens before that step (a full disk, a crash, a lost
//!   machine) leaves the old file as it was; after it, the new file is
//!   complete.
//! * **Nobody else's lines change.** The edits are functions from bytes to
//!   bytes that copy every line they are not about as it stands. The C
//!   module reads and prints each entry instead, which drops comments and
//!   lines it cannot parse.

use crate::userdb;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// File contents with password hashes in them.
pub type Contents = Zeroizing<Vec<u8>>;

/// The password file lock, held until dropped.
#[derive(Debug)]
pub struct Lock {
    // Order matters: the file is closed, which releases the lock between
    // processes, before the next thread may open it. (A process that closes
    // any descriptor of a file loses its locks on it.)
    _file: File,
    _threads: MutexGuard<'static, ()>,
}

/// A `fcntl` lock belongs to the whole process, so it does not keep the
/// daemon's threads apart. This does.
static THREADS: Mutex<()> = Mutex::new(());

impl Lock {
    /// Like `lckpwdf(3)`: wait up to `patience` (15 seconds there).
    pub fn acquire(path: &Path, patience: Duration) -> io::Result<Lock> {
        let until = Instant::now() + patience;
        let busy = || io::Error::from(io::ErrorKind::WouldBlock);
        let pause = || {
            if Instant::now() >= until {
                return Err(busy());
            }
            std::thread::sleep(Duration::from_millis(5));
            Ok(())
        };
        let threads = loop {
            match THREADS.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(p)) => break p.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => pause()?,
            }
        };
        let file = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(path)?;
        loop {
            match rustix::fs::fcntl_lock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Lock { _file: file, _threads: threads }),
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::ACCESS) => pause()?,
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// Removes the half-made file unless it took its place.
struct Temp<'a> {
    path: &'a Path,
    keep: bool,
}

impl Drop for Temp<'_> {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(self.path);
        }
    }
}

/// Replace the file at `path` by `edit` of its contents. Owner, mode, ACLs
/// and security label carry over. A symbolic link stays one: the file it
/// leads to is replaced, as shadow-utils does.
pub fn replace(_lock: &Lock, path: &Path, edit: impl FnOnce(&[u8]) -> io::Result<Contents>) -> io::Result<()> {
    let path = std::fs::canonicalize(path)?;
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let mut old = File::open(&path)?;
    let meta = old.metadata()?;
    if !meta.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Reserve the size, so that reading does not leave copies of the
    // contents behind in memory that was outgrown.
    let mut before = Zeroizing::new(Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0) + 1));
    old.read_to_end(&mut before)?;
    let after = edit(&before)?;

    // One fixed name rather than a random one: the lock is held, so nobody
    // else is using it, and what a crash left behind is cleaned up by the
    // next change instead of staying in /etc for good.
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(name);
    temp_name.push(".oxipam");
    let temp_path = dir.join(temp_name);
    match std::fs::remove_file(&temp_path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    // Nobody but root may open it until it has the old file's owner; a new
    // file, so what someone may have open is not what is written to.
    let mut new = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp_path)?;
    let mut temp = Temp { path: &temp_path, keep: false };
    new.write_all(&after)?;
    copy_xattrs(&old, &new);
    fchown(&new, Some(meta.uid()), Some(meta.gid()))?;
    new.set_permissions(std::fs::Permissions::from_mode(meta.mode() & 0o7777))?;
    new.sync_all()?;
    std::fs::rename(&temp_path, &path)?;
    temp.keep = true;
    // The change is made; this is so that it is also what a machine that
    // loses power now comes back with. Not all file systems can do it.
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// ACLs and the SELinux label. Where the file system has none, or an
/// attribute may not be set, the new file gets by without.
fn copy_xattrs(from: &File, to: &File) {
    let mut names = vec![0u8; 4096];
    let Ok(n) = rustix::fs::flistxattr(from, &mut names) else { return };
    for name in names[..n].split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let mut value = vec![0u8; 65_536];
        if let Ok(len) = rustix::fs::fgetxattr(from, name, &mut value) {
            let _ = rustix::fs::fsetxattr(to, name, &value[..len], rustix::fs::XattrFlags::empty());
        }
    }
}

/// The lines of a file, each with its newline if it has one.
fn lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split_inclusive(|b| *b == b'\n')
}

fn body(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\n").unwrap_or(line)
}

/// Is this the line of `user`?
fn is_of(line: &[u8], user: &str) -> bool {
    body(line).strip_prefix(user.as_bytes()).is_some_and(|rest| rest.is_empty() || rest[0] == b':')
}

/// A buffer that will not have to grow: growing leaves the old one, with
/// hashes in it, in freed memory.
fn buffer(text: &[u8], added: usize) -> Contents {
    Zeroizing::new(Vec::with_capacity(text.len() + added + 2))
}

fn end_line(out: &mut Vec<u8>) {
    if out.last().is_some_and(|b| *b != b'\n') {
        out.push(b'\n');
    }
}

/// Can `field` stand in an account file?
fn check_field(field: &str) -> io::Result<()> {
    if field.contains([':', '\n', '\0']) { Err(io::ErrorKind::InvalidInput.into()) } else { Ok(()) }
}

/// `line` with field `index` replaced; the rest of it as it stands.
fn with_field(out: &mut Vec<u8>, line: &[u8], index: usize, value: &[u8]) {
    for (i, field) in line.split(|b| *b == b':').enumerate() {
        if i > 0 {
            out.push(b':');
        }
        out.extend_from_slice(if i == index { value } else { field });
    }
}

/// The shadow file with a new hash for `user`, changed on day `today`
/// (days since 1970). A user without an entry gets one.
pub fn shadow_with_hash(text: &[u8], user: &str, hash: &str, today: u64) -> io::Result<Contents> {
    check_field(user)?;
    check_field(hash)?;
    // Day 0 means "must be changed at the next login"; the C module leaves
    // the field empty while the clock is not set yet.
    let day = if today == 0 { String::new() } else { today.to_string() };
    let copies = lines(text).filter(|l| is_of(l, user)).count() + 1;
    let mut out = buffer(text, copies * (user.len() + hash.len() + 32));
    let mut found = false;
    for line in lines(text) {
        if !is_of(line, user) {
            out.extend_from_slice(line);
        } else if std::str::from_utf8(body(line)).ok().and_then(userdb::parse_shadow).is_some() {
            let hashed = {
                let mut l = Zeroizing::new(Vec::with_capacity(line.len() + hash.len() + 1));
                with_field(&mut l, body(line), 1, hash.as_bytes());
                l
            };
            with_field(&mut out, &hashed, 2, day.as_bytes());
            out.push(b'\n');
            found = true;
        }
        // Else it is this user's but no entry anyone can read. The C module
        // drops it too, and the user gets a proper one below.
    }
    if !found {
        end_line(&mut out);
        out.extend_from_slice(format!("{user}:").as_bytes());
        out.extend_from_slice(hash.as_bytes());
        out.extend_from_slice(format!(":{day}::::::\n").as_bytes());
    }
    Ok(out)
}

/// The passwd file with a new password field for `user`, who must be in it.
pub fn passwd_with_field(text: &[u8], user: &str, value: &str) -> io::Result<Contents> {
    check_field(user)?;
    check_field(value)?;
    let copies = lines(text).filter(|l| is_of(l, user)).count();
    let mut out = buffer(text, copies * (value.len() + 1));
    let mut found = false;
    for line in lines(text) {
        if is_of(line, user) && userdb::parse_passwd(&String::from_utf8_lossy(body(line))).is_some() {
            with_field(&mut out, body(line), 1, value.as_bytes());
            out.push(b'\n');
            found = true;
        } else {
            out.extend_from_slice(line);
        }
    }
    if found { Ok(out) } else { Err(io::ErrorKind::NotFound.into()) }
}

/// pam_unix's list of old passwords with one more hash for `user`, keeping
/// the `keep` newest. A line is `name:uid:count:hash,hash,...`.
pub fn history_with(text: &[u8], user: &str, uid: u32, hash: &str, keep: u32) -> io::Result<Contents> {
    check_field(user)?;
    check_field(hash)?;
    let copies = lines(text).filter(|l| is_of(l, user)).count() + 1;
    let mut out = buffer(text, copies * (user.len() + hash.len() + 32));
    let mut found = false;
    for line in lines(text) {
        if !is_of(line, user) {
            out.extend_from_slice(line);
            continue;
        }
        if keep == 0 {
            found = true;
            continue;
        }
        let mut fields = body(line).splitn(4, |b| *b == b':');
        let (Some(name), Some(id), Some(count)) = (fields.next(), fields.next(), fields.next()) else { continue };
        let count = std::str::from_utf8(count).ok().and_then(|c| c.parse::<u32>().ok());
        let mut hashes: Vec<&[u8]> =
            fields.next().unwrap_or(b"").split(|b| *b == b',').filter(|h| !h.is_empty()).collect();
        // The count is what the file says, not what is there: the C module
        // goes by it, and so must we for both to write the same file.
        let mut count = count.map_or(0, |c| c.saturating_add(1));
        while count > keep && !hashes.is_empty() {
            hashes.remove(0);
            count -= 1;
        }
        hashes.push(hash.as_bytes());
        out.extend_from_slice(name);
        out.push(b':');
        out.extend_from_slice(id);
        out.extend_from_slice(format!(":{count}:").as_bytes());
        out.extend_from_slice(&hashes.join(&b','));
        out.push(b'\n');
        found = true;
    }
    if !found {
        end_line(&mut out);
        out.extend_from_slice(format!("{user}:{uid}:1:").as_bytes());
        out.extend_from_slice(hash.as_bytes());
        out.push(b'\n');
    }
    Ok(out)
}

/// The old hashes listed for `user`.
pub fn history_of(text: &[u8], user: &str) -> Vec<Zeroizing<String>> {
    let Some(line) = lines(text).find(|l| is_of(l, user)) else { return Vec::new() };
    let hashes = body(line).splitn(4, |b| *b == b':').nth(3).unwrap_or(b"");
    hashes
        .split(|b| *b == b',')
        .filter(|h| !h.is_empty())
        .map(|h| Zeroizing::new(String::from_utf8_lossy(h).into_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHADOW: &[u8] = b"# kept\nroot:!:1::::::\nalice:$6$old:19000:0:99999:7::: \nalicex:$6$x:1::::::\n\xff\xfe odd\nbroken\nbob:h:1:2:3";

    fn text(c: io::Result<Contents>) -> String {
        String::from_utf8_lossy(&c.unwrap()).into_owned()
    }

    #[test]
    fn shadow_changes_one_line() {
        // A stray space keeps glibc from reading alice's flag field, and us
        // from nothing: only the first eight fields matter.
        let new = shadow_with_hash(SHADOW, "alice", "$y$new", 20_000).unwrap();
        let (a, b): (Vec<_>, Vec<_>) = (lines(SHADOW).collect(), lines(&new).collect());
        assert_eq!(a.len(), b.len());
        for (i, (a, b)) in a.iter().zip(&b).enumerate() {
            if i == 2 {
                assert_eq!(*b, b"alice:$y$new:20000:0:99999:7::: \n");
            } else {
                assert_eq!(a, b);
            }
        }
    }

    #[test]
    fn shadow_adds_and_repairs() {
        assert_eq!(text(shadow_with_hash(b"a:b:1::::::", "bob", "H", 5)), "a:b:1::::::\nbob:H:5::::::\n");
        assert_eq!(text(shadow_with_hash(b"", "bob", "H", 0)), "bob:H:::::::\n");
        assert_eq!(text(shadow_with_hash(b"bob\nx:y:1::::::\n", "bob", "H", 5)), "x:y:1::::::\nbob:H:5::::::\n");
        // The old form with five fields.
        assert_eq!(text(shadow_with_hash(b"bob:h:1:2:3", "bob", "H", 5)), "bob:H:5:2:3\n");
        assert!(shadow_with_hash(b"", "bob", "a:b", 5).is_err());
        assert!(shadow_with_hash(b"", "bob", "a\nroot::", 5).is_err());
    }

    #[test]
    fn passwd_changes_one_field() {
        let old = b"#c\nbob:x:1:1:B, b:/home/bob:/bin/sh\nbobby:x:2:2::/:\n+::::::\n";
        assert_eq!(
            text(passwd_with_field(old, "bob", "H")),
            "#c\nbob:H:1:1:B, b:/home/bob:/bin/sh\nbobby:x:2:2::/:\n+::::::\n"
        );
        assert!(passwd_with_field(old, "bo", "H").is_err());
    }

    #[test]
    fn history() {
        let one = history_with(b"", "bob", 7, "h1", 2).unwrap();
        assert_eq!(&one[..], b"bob:7:1:h1\n");
        let two = history_with(&one, "bob", 7, "h2", 2).unwrap();
        assert_eq!(&two[..], b"bob:7:2:h1,h2\n");
        let three = history_with(&two, "bob", 7, "h3", 2).unwrap();
        assert_eq!(&three[..], b"bob:7:2:h2,h3\n");
        assert_eq!(history_of(&three, "bob").iter().map(|h| h.as_str()).collect::<Vec<_>>(), ["h2", "h3"]);
        assert!(history_of(&three, "bo").is_empty());
        assert_eq!(&history_with(&three, "bob", 7, "h4", 0).unwrap()[..], b"");
    }

    #[test]
    fn replace_is_all_or_nothing() {
        let dir = std::env::temp_dir().join(format!("oxipam-pwfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let (file, link) = (dir.join("shadow"), dir.join("link"));
        std::fs::write(&file, b"old\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink("shadow", &link).unwrap();
        // Left behind by a crash.
        std::fs::write(dir.join(".shadow.oxipam"), b"half").unwrap();

        let lock = Lock::acquire(&dir.join("lock"), Duration::ZERO).unwrap();
        assert_eq!(
            Lock::acquire(&dir.join("lock"), Duration::from_millis(20)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(replace(&lock, &link, |_| Err(io::ErrorKind::Other.into())).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"old\n");
        replace(&lock, &link, |old| {
            assert_eq!(old, b"old\n");
            Ok(Zeroizing::new(b"new\n".to_vec()))
        })
        .unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"new\n");
        assert!(link.is_symlink());
        assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o7777, 0o640);
        assert!(!dir.join(".shadow.oxipam").exists());
        drop(lock);
        Lock::acquire(&dir.join("lock"), Duration::ZERO).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
