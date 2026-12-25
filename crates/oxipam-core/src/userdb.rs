//! The account files, read directly: `/etc/passwd`, `/etc/shadow`,
//! `/etc/group`.
//!
//! The daemon does not go through NSS: NSS loads C plugins into the calling
//! process, which is what this project exists to avoid. Accounts that live
//! elsewhere (LDAP, systemd-homed, DynamicUser) are not visible here yet.

use crate::host::Paths;
use std::io;
use std::path::Path;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Passwd {
    pub name: String,
    pub passwd: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub dir: String,
    pub shell: String,
}

/// A shadow entry. Numeric fields are `None` when empty, which C code sees
/// as -1.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Shadow {
    pub name: String,
    pub hash: String,
    pub lastchg: Option<i64>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub warn: Option<i64>,
    pub inact: Option<i64>,
    pub expire: Option<i64>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Group {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

fn read_lines(path: &Path) -> io::Result<Vec<String>> {
    let bytes = std::fs::read(path)?;
    Ok(String::from_utf8_lossy(&bytes).lines().map(str::to_owned).collect())
}

pub(crate) fn parse_passwd(line: &str) -> Option<Passwd> {
    if line.starts_with(['+', '-', '#']) {
        return None;
    }
    let f: Vec<&str> = line.split(':').collect();
    if f.len() != 7 || f[0].is_empty() {
        return None;
    }
    Some(Passwd {
        name: f[0].to_owned(),
        passwd: f[1].to_owned(),
        uid: f[2].parse().ok()?,
        gid: f[3].parse().ok()?,
        gecos: f[4].to_owned(),
        dir: f[5].to_owned(),
        shell: f[6].to_owned(),
    })
}

fn num(s: &str) -> Option<Option<i64>> {
    let s = s.trim();
    if s.is_empty() { Some(None) } else { s.parse::<i64>().ok().map(Some) }
}

pub(crate) fn parse_shadow(line: &str) -> Option<Shadow> {
    if line.starts_with(['+', '-', '#']) {
        return None;
    }
    let f: Vec<&str> = line.split(':').collect();
    // name:hash:lastchg:min:max:warn:inact:expire:reserved, or the old
    // form that ends after max.
    let old = f.len() == 5 || (f.len() == 6 && f[5].trim().is_empty());
    if (f.len() < 8 && !old) || f[0].is_empty() {
        return None;
    }
    let rest = |i: usize| f.get(i).map_or(Some(None), |s| num(s));
    Some(Shadow {
        name: f[0].to_owned(),
        hash: f[1].to_owned(),
        lastchg: num(f[2])?,
        min: num(f[3])?,
        max: num(f[4])?,
        warn: rest(5)?,
        inact: rest(6)?,
        expire: rest(7)?,
    })
}

fn parse_group(line: &str) -> Option<Group> {
    if line.starts_with(['+', '-', '#']) {
        return None;
    }
    let f: Vec<&str> = line.split(':').collect();
    if f.len() != 4 || f[0].is_empty() {
        return None;
    }
    Some(Group {
        name: f[0].to_owned(),
        gid: f[2].parse().ok()?,
        members: f[3].split(',').filter(|m| !m.is_empty()).map(str::to_owned).collect(),
    })
}

pub fn getpwnam(paths: &Paths, name: &str) -> Option<Passwd> {
    read_lines(&paths.passwd).ok()?.iter().filter_map(|l| parse_passwd(l)).find(|p| p.name == name)
}

pub fn getpwuid(paths: &Paths, uid: u32) -> Option<Passwd> {
    read_lines(&paths.passwd).ok()?.iter().filter_map(|l| parse_passwd(l)).find(|p| p.uid == uid)
}

pub fn name_of_uid(paths: &Paths, uid: u32) -> Option<String> {
    getpwuid(paths, uid).map(|p| p.name)
}

/// `Err` means the shadow file could not be read at all.
pub fn getspnam(paths: &Paths, name: &str) -> io::Result<Option<Shadow>> {
    Ok(read_lines(&paths.shadow)?.iter().filter_map(|l| parse_shadow(l)).find(|s| s.name == name))
}

pub fn getgrnam(paths: &Paths, name: &str) -> Option<Group> {
    read_lines(&paths.group).ok()?.iter().filter_map(|l| parse_group(l)).find(|g| g.name == name)
}

pub fn getgrgid(paths: &Paths, gid: u32) -> Option<Group> {
    read_lines(&paths.group).ok()?.iter().filter_map(|l| parse_group(l)).find(|g| g.gid == gid)
}

/// `pam_modutil_user_in_group_nam_nam`: listed as a member, or the group is
/// the user's primary group.
pub fn user_in_group(paths: &Paths, user: &Passwd, group: &Group) -> bool {
    let _ = paths;
    user.gid == group.gid || group.members.iter().any(|m| *m == user.name)
}

/// All groups a user belongs to (primary first), like `getgrouplist`.
pub fn group_list(paths: &Paths, user: &Passwd) -> Vec<u32> {
    let mut gids = vec![user.gid];
    if let Ok(lines) = read_lines(&paths.group) {
        for g in lines.iter().filter_map(|l| parse_group(l)) {
            if g.members.iter().any(|m| *m == user.name) && !gids.contains(&g.gid) {
                gids.push(g.gid);
            }
        }
    }
    gids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_entries() {
        let p = parse_passwd("alice:x:1000:100:Alice A,,,:/home/alice:/bin/bash").unwrap();
        assert_eq!((p.uid, p.gid, p.shell.as_str()), (1000, 100, "/bin/bash"));
        assert!(parse_passwd("+::::::").is_none());
        assert!(parse_passwd("broken:x:notanumber:1::/:/bin/sh").is_none());
        let s = parse_shadow("alice:$6$salt$hash:19000:0:99999:7:::").unwrap();
        assert_eq!(s.lastchg, Some(19000));
        assert_eq!(s.inact, None);
        assert_eq!(s.expire, None);
        let g = parse_group("wheel:x:10:alice,bob").unwrap();
        assert_eq!(g.members, ["alice", "bob"]);
        assert!(parse_group("empty:x:11:").unwrap().members.is_empty());
    }
}
