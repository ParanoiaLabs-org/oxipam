//! What a module host may do: only what the C modules in this service's
//! stacks need.
//!
//! The helper that runs C modules is root, as the application would have
//! been. But it is a process of its own, so it can give up what its modules
//! have no use for before it loads the first of them. The engine works out
//! what that is; the helper does it (`sandbox.rs` in the shim) and cannot
//! undo it.
//!
//! Three levels, because there are three kinds of module:
//!
//! - A module of Linux-PAM whose source we went through: it gets what is
//!   written down for it in [`Needs::of`], and nothing else.
//! - Any other module: [`Level::Wide`]. We do not know what it does, and it
//!   has to keep working, so it loses only what no PAM module has a reason
//!   to do (load kernel modules, trace processes, reboot, ...).
//! - A module whose purpose is to run programs that the administrator
//!   chose (pam_exec): [`Level::Open`]. We do not know what those need.
//!
//! One helper serves all C modules of a transaction, so it gets the union.

use crate::config::{Entry, Flavor, ModType, ServiceConfig};
use crate::host::Paths;
use oxipam_proto::Op;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub enum Level {
    /// Only what the other fields of [`Needs`] say.
    #[default]
    Listed,
    /// Anything but what no PAM module does.
    Wide,
    /// Anything.
    Open,
}

/// What a helper may do.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Needs {
    pub level: Level,
    /// Files and directories (with all below) it may write to. Reading is
    /// not restricted: configuration may name a file anywhere.
    pub write: BTreeSet<PathBuf>,
    /// Internet sockets.
    pub net: bool,
    /// Look up netgroups, which few modules do and which often come from
    /// NIS where nothing else does.
    pub netgroups: bool,
    /// Start other programs, which are held to the same limits.
    pub exec: bool,
    /// The home directories of the user and of the caller; filled in as
    /// `write` when the helper is started.
    pub homes: bool,
}

/// The operations of a kind of stack line.
fn ops(kind: ModType) -> &'static [Op] {
    match kind {
        ModType::Auth => &[Op::Authenticate, Op::Setcred],
        ModType::Account => &[Op::AcctMgmt],
        ModType::Session => &[Op::OpenSession, Op::CloseSession],
        ModType::Password => &[Op::Chauthtok],
    }
}

/// The value of `name=value` among a module's arguments.
fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().find_map(|a| a.strip_prefix(name)?.strip_prefix('='))
}

/// The value of `name = value` in a module's own configuration file.
fn setting(file: &Path, name: &str) -> Option<String> {
    let text = std::fs::read_to_string(file).ok()?;
    text.lines().find_map(|l| Some(l.trim().strip_prefix(name)?.trim_start().strip_prefix('=')?.trim().to_owned()))
}

/// Options of the agent modules that lead away from the user's own agent.
/// One of the two ignores case.
fn elsewhere(arg: &str) -> bool {
    let arg = arg.to_ascii_lowercase();
    arg.starts_with("authorized_keys_command") || arg.starts_with("ssh_agent_addr")
}

/// The directory of a file whose name may have `~` or `${USER}` in it: as
/// much of it as is fixed. `None` when it starts with a home directory.
fn fixed_part(file: &str) -> Option<PathBuf> {
    let fixed = &file[..file.find(['$', '~', '%']).unwrap_or(file.len())];
    let dir = fixed.rfind('/').map(|i| &fixed[..i])?;
    (dir.starts_with('/') && dir.len() > 1).then(|| PathBuf::from(dir))
}

impl Needs {
    fn at(level: Level) -> Needs {
        Needs { level, ..Needs::default() }
    }

    fn writing<P: Into<PathBuf>>(paths: impl IntoIterator<Item = P>) -> Needs {
        Needs { write: paths.into_iter().map(Into::into).collect(), ..Needs::default() }
    }

    /// What one module needs for the operations it is asked for. From the
    /// source of Linux-PAM 1.7.3 (and 1.5.3 for the modules dropped since).
    fn of(name: &str, args: &[String], flavor: Flavor) -> Needs {
        match name {
            // Read files, look users up, talk to the user.
            "pam_canonicalize_user" | "pam_debug" | "pam_deny" | "pam_echo" | "pam_env"
            | "pam_faildelay" | "pam_ftp" | "pam_issue" | "pam_listfile" | "pam_localuser" | "pam_mail"
            | "pam_nologin" | "pam_permit" | "pam_rootok" | "pam_securetty" | "pam_shells" | "pam_stress"
            | "pam_userdb" | "pam_usertype" | "pam_warn"
            | "pam_wheel" => Needs::default(),
            // Debian's runs the scripts in /etc/update-motd.d.
            "pam_motd" if flavor == Flavor::Debian => Needs::at(Level::Open),
            "pam_motd" => Needs::default(),
            "pam_succeed_if" | "pam_time" => Needs { netgroups: true, ..Needs::default() },
            // Resolve host names.
            "pam_access" | "pam_rhosts" => Needs { net: true, ..Needs::default() },
            "pam_faillock" => {
                let conf = arg(args, "conf").unwrap_or("/etc/security/faillock.conf");
                let dir = arg(args, "dir").map(str::to_owned).or_else(|| setting(Path::new(conf), "dir"));
                Needs::writing([dir.unwrap_or_else(|| "/var/run/faillock".to_owned())])
            }
            "pam_lastlog" => Needs::writing(["/var/log"]),
            "pam_timestamp" => Needs::writing([arg(args, "timestampdir").unwrap_or("/var/run/pam_timestamp")]),
            // The password files are replaced by renaming a new one over
            // them, under a lock file next to them: all of /etc. The old
            // password is checked by a helper program, unix_chkpwd.
            "pam_unix" => Needs { exec: true, net: args.iter().any(|a| a == "nis"), ..Needs::writing(["/etc"]) },
            "pam_pwhistory" => {
                let conf = arg(args, "conf").unwrap_or("/etc/security/pwhistory.conf");
                let file = arg(args, "file").map(str::to_owned).or_else(|| setting(Path::new(conf), "file"));
                let dir = file.as_deref().and_then(|f| Path::new(f).parent()).map(Path::to_path_buf);
                // Under SELinux a helper program reads and writes the file.
                Needs { exec: true, ..Needs::writing(std::iter::once(PathBuf::from("/etc")).chain(dir)) }
            }
            // Runs xauth, which locks and rewrites the files it is given;
            // they are in the two home directories or where XAUTHORITY says.
            "pam_xauth" => Needs { exec: true, homes: true, ..Needs::writing(["/run/user", "/tmp"]) },
            // From here on not Linux-PAM's own. util-linux 2.42: an SQLite
            // database, which keeps its journal next to itself.
            "pam_lastlog2" => {
                let db = Path::new(arg(args, "database").unwrap_or("/var/lib/lastlog/lastlog2.db"));
                Needs::writing(db.parent().map(Path::to_path_buf))
            }
            // SSSD 2.x: hands everything to its daemon over a socket.
            "pam_sss" => Needs::default(),
            // Ask an agent over its socket. They may run a command that
            // lists the keys, or be told of an agent elsewhere (whose
            // socket would be covered up): then they are left alone.
            "pam_ssh_agent_auth" | "pam_rssh" | "libpam_rssh" if !args.iter().any(|a| elsewhere(a)) => Needs::default(),
            // Counters and used codes are written back by renaming a new
            // file over the old one.
            "pam_google_authenticator" => {
                Needs { homes: true, ..Needs::writing(arg(args, "secret").and_then(fixed_part)) }
            }
            "pam_oath" => Needs { homes: true, ..Needs::writing(arg(args, "usersfile").and_then(fixed_part)) },
            "pam_exec" | "pam_filter" | "pam_mkhomedir" | "pam_script" => Needs::at(Level::Open),
            _ => Needs::at(Level::Wide),
        }
    }

    fn add(&mut self, other: Needs) {
        self.level = self.level.max(other.level);
        self.write.extend(other.write);
        self.net |= other.net;
        self.netgroups |= other.netgroups;
        self.exec |= other.exec;
        self.homes |= other.homes;
    }

    /// Whether a helper started with `self` can do what `other` asks.
    pub fn cover(&self, other: &Needs) -> bool {
        self.level > other.level
            || self.level == other.level
                && (self.level != Level::Listed
                    || (self.net || !other.net)
                        && (self.exec || !other.exec)
                        && other.write.iter().all(|w| self.write.iter().any(|have| w.starts_with(have))))
    }

    /// What the C modules of a service need, for every operation that
    /// would run one.
    pub fn of_service(cfg: &ServiceConfig, flavor: Flavor) -> Needs {
        let mut all = Needs::default();
        for kind in [ModType::Auth, ModType::Session, ModType::Account, ModType::Password] {
            let hosted = |e: &&Entry| e.module.as_ref().is_some_and(|m| ops(kind).iter().any(|op| m.is_hosted(*op, &e.args)));
            for e in cfg.chain(kind).0.entries.iter().filter(hosted) {
                all.add(Needs::of(&e.mod_name, &e.args, flavor));
            }
        }
        all
    }

    /// Fill in what depends on this machine and this transaction.
    pub fn settle(&mut self, paths: &Paths, homes: impl IntoIterator<Item = PathBuf>) {
        if self.homes {
            self.write.extend(homes.into_iter().filter(|h| h.is_absolute() && h.parent().is_some()));
        }
        // A user lookup may itself go to the network, when it is not left
        // to a daemon.
        self.net |= !lookups_stay_local(&paths.nsswitch, self.netgroups);
    }

    /// The helper's command line.
    pub fn to_args(&self) -> Vec<OsString> {
        let mut out: Vec<OsString> = Vec::new();
        match self.level {
            Level::Open => out.push("open".into()),
            Level::Wide => out.push("wide".into()),
            Level::Listed => {
                out.push("listed".into());
                for (on, word) in [(self.net, "net"), (self.exec, "exec")] {
                    if on {
                        out.push(word.into());
                    }
                }
                for w in &self.write {
                    let mut a = OsString::from("write=");
                    a.push(w);
                    out.push(a);
                }
            }
        }
        out
    }
}

/// Whether every source of users and groups (and netgroups, if asked) in nsswitch.conf is a file or a
/// daemon on this machine.
fn lookups_stay_local(nsswitch: &Path, netgroups: bool) -> bool {
    const LOCAL: &[&str] =
        &["files", "compat", "systemd", "mymachines", "myhostname", "resolve", "sss", "winbind", "db", "altfiles", "cache"];
    let Ok(text) = std::fs::read_to_string(nsswitch) else {
        // glibc's own default is files.
        return true;
    };
    text.lines()
        .filter_map(|l| l.split('#').next()?.split_once(':'))
        .filter(|(db, _)| matches!(db.trim(), "passwd" | "group" | "shadow" | "initgroups") || netgroups && db.trim() == "netgroup")
        .flat_map(|(_, sources)| sources.split_whitespace())
        // `[NOTFOUND=return]` is not a source.
        .filter(|w| !w.starts_with('[') && !w.ends_with(']'))
        .all(|s| LOCAL.contains(&s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn needs(name: &str, args: &[&str]) -> Needs {
        Needs::of(name, &args.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>(), Flavor::Upstream)
    }

    #[test]
    fn a_union_covers_its_parts() {
        let parts = [
            needs("pam_env", &[]),
            needs("pam_unix", &["nis"]),
            needs("pam_faillock", &["dir=/run/x"]),
            needs("pam_xauth", &[]),
            needs("pam_u2f", &[]),
            needs("pam_exec", &["/bin/true"]),
        ];
        let mut all = Needs::default();
        for p in &parts {
            assert!(!all.cover(p) || *p == Needs::default());
            all.add(p.clone());
            assert!(all.cover(p));
        }
        assert!(parts.iter().all(|p| all.cover(p)));
        assert_eq!(all.to_args(), ["open"]);
    }

    #[test]
    fn options_say_where_a_module_writes() {
        assert_eq!(needs("pam_faillock", &["dir=/run/x"]).to_args(), ["listed", "write=/run/x"]);
        assert_eq!(
            needs("pam_pwhistory", &["file=/var/lib/pw/old"]).to_args(),
            ["listed", "exec", "write=/etc", "write=/var/lib/pw"]
        );
        // A file below a directory that is granted needs nothing more.
        assert!(needs("pam_unix", &[]).cover(&Needs::writing(["/etc/security"])));
        assert!(!needs("pam_unix", &[]).cover(&Needs::writing(["/etcetera"])));
    }

    #[test]
    fn file_names_with_users_in_them() {
        for (name, dir) in [
            ("/var/otp/${USER}/.ga", Some("/var/otp")),
            ("/etc/users.oath", Some("/etc")),
            ("${HOME}/.ga", None),
            ("~/.ga", None),
            // Granting the root directory would be granting everything.
            ("/${USER}", None),
            ("/users.oath", None),
        ] {
            assert_eq!(fixed_part(name), dir.map(PathBuf::from), "{name}");
        }
        assert_eq!(needs("pam_ssh_agent_auth", &["file=/etc/ssh/keys/%u"]).to_args(), ["listed"]);
        assert_eq!(needs("pam_ssh_agent_auth", &["Authorized_Keys_Command=/bin/x"]).to_args(), ["wide"]);
        assert_eq!(needs("pam_lastlog2", &["silent"]).to_args(), ["listed", "write=/var/lib/lastlog"]);
    }

    #[test]
    fn unknown_modules_keep_working() {
        assert_eq!(needs("pam_fprintd", &[]).to_args(), ["wide"]);
    }

    #[test]
    fn name_service_on_the_network() {
        let f = std::env::temp_dir().join(format!("oxipam-nss-{}", std::process::id()));
        for (text, local, with_netgroups) in [
            ("passwd: files systemd\nhosts: files dns\n", true, true),
            ("passwd: files ldap # sss\n", false, false),
            ("passwd: files\ngroup: files [SUCCESS=merge] systemd\nnetgroup: nis\n", true, false),
            ("", true, true),
        ] {
            std::fs::write(&f, text).unwrap();
            assert_eq!(lookups_stay_local(&f, false), local, "{text}");
            assert_eq!(lookups_stay_local(&f, true), with_netgroups, "{text}");
        }
        let _ = std::fs::remove_file(&f);
        assert!(lookups_stay_local(&f, true));
    }
}
