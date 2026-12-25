//! Everything outside the transaction that the engine depends on: where
//! configuration and account files live, which modules exist, where logs go.
//! Tests build a `Host` that points at a temporary directory.

use crate::config::{ConfDirs, ModuleLookup, extract_modulename};
use crate::log::Logger;
use crate::module::Module;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Files the native modules read.
#[derive(Clone, Debug)]
pub struct Paths {
    /// Where the distribution's own configuration is, for files that are
    /// not in `/etc` (Linux-PAM's `--enable-vendordir`). In nixpkgs it is
    /// in linux-pam's store path.
    pub vendor: Option<PathBuf>,
    pub passwd: PathBuf,
    pub shadow: PathBuf,
    /// What `lckpwdf(3)` locks.
    pub password_lock: PathBuf,
    /// pam_unix `remember=`: the old passwords.
    pub old_passwords: PathBuf,
    pub group: PathBuf,
    /// pam_nologin: first existing file wins.
    pub nologin: Vec<PathBuf>,
    pub shells: PathBuf,
    pub securetty: PathBuf,
    pub environment: PathBuf,
    pub pam_env_conf: PathBuf,
    pub limits_conf: PathBuf,
    pub limits_d: PathBuf,
    pub login_defs: PathBuf,
    pub nsswitch: PathBuf,
    /// The proc file system (limits and priority of the calling process).
    pub proc: PathBuf,
    /// logind's session records.
    pub logind_sessions: PathBuf,
    /// Exists when logind is running.
    pub logind_seats: PathBuf,
    /// logind's Varlink socket.
    pub logind_varlink: PathBuf,
    pub utmp: PathBuf,
    /// Where local X servers listen.
    pub x11_sockets: PathBuf,
    /// The sys file system.
    pub sys: PathBuf,
}

impl Paths {
    pub fn system() -> Paths {
        Paths::under(Path::new("/"))
    }

    /// The usual layout below `root`.
    pub fn under(root: &Path) -> Paths {
        let p = |s: &str| root.join(s.trim_start_matches('/'));
        Paths {
            vendor: None,
            passwd: p("/etc/passwd"),
            shadow: p("/etc/shadow"),
            password_lock: p("/etc/.pwd.lock"),
            old_passwords: p("/etc/security/opasswd"),
            group: p("/etc/group"),
            nologin: vec![p("/var/run/nologin"), p("/etc/nologin")],
            shells: p("/etc/shells"),
            securetty: p("/etc/securetty"),
            environment: p("/etc/environment"),
            pam_env_conf: p("/etc/security/pam_env.conf"),
            limits_conf: p("/etc/security/limits.conf"),
            limits_d: p("/etc/security/limits.d"),
            login_defs: p("/etc/login.defs"),
            nsswitch: p("/etc/nsswitch.conf"),
            proc: p("/proc"),
            logind_sessions: p("/run/systemd/sessions"),
            logind_seats: p("/run/systemd/seats"),
            logind_varlink: p("/run/systemd/io.systemd.Login"),
            utmp: p("/var/run/utmp"),
            x11_sockets: p("/tmp/.X11-unix"),
            sys: p("/sys"),
        }
    }
}

impl Paths {
    /// `file`, or the vendor's `name` if there is no such file.
    pub fn or_vendor(&self, file: &Path, name: &str) -> PathBuf {
        let missing = std::fs::metadata(file).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
        match &self.vendor {
            Some(dir) if missing => dir.join(name),
            _ => file.to_owned(),
        }
    }
}

/// How to run modules that have no native port.
#[derive(Clone, Debug, Default)]
pub struct Legacy {
    /// The `oxipam-modhost` program. `None`: C modules are not run at all.
    pub program: Option<PathBuf>,
    /// A socket on which the service manager starts a helper for every
    /// connection. The helper is then no child of the daemon and does not
    /// live under the limits of the daemon's own service.
    pub socket: Option<PathBuf>,
    /// Where to look for `pam_x.so` when the configured path does not exist
    /// (after a switch, configurations may name a directory that only holds
    /// oxipam's library).
    pub dirs: Vec<PathBuf>,
    /// Let helpers do anything (`--helper-sandbox off`).
    pub no_sandbox: bool,
    /// Modules to run from their `.so` even though a native port exists.
    pub prefer: BTreeSet<String>,
}

/// Modules by name (`pam_unix`, not `pam_unix.so`): native ones, and C
/// modules to run in the module host.
#[derive(Clone, Default)]
pub struct Registry {
    map: BTreeMap<String, Arc<dyn Module>>,
    pub legacy: Legacy,
}

impl Registry {
    pub fn empty() -> Registry {
        Registry::default()
    }

    pub fn insert(&mut self, name: &str, module: Arc<dyn Module>) {
        self.map.insert(name.to_owned(), module);
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.map.keys().map(String::as_str)
    }

    /// The `.so` for a module, if hosting is configured and the file exists.
    fn find_legacy(&self, mod_path: &str, name: &str) -> Option<crate::hosted::Hosted> {
        let program = self.legacy.program.clone()?;
        let file = format!("{name}.so");
        let configured = Path::new(mod_path);
        let path = if configured.is_absolute() && configured.is_file() {
            configured.to_path_buf()
        } else {
            self.legacy.dirs.iter().map(|d| d.join(&file)).find(|p| p.is_file())?
        };
        Some(crate::hosted::Hosted { path, name: name.to_owned(), program, socket: self.legacy.socket.clone(), no_sandbox: self.legacy.no_sandbox })
    }
}

impl ModuleLookup for Registry {
    /// A module path resolves by its file name: `/any/dir/pam_unix.so` is
    /// the native `pam_unix`. The directory is ignored on purpose, so that
    /// configurations naming Linux-PAM's own store path keep working after
    /// the switch.
    fn lookup(&self, mod_path: &str) -> Option<Arc<dyn Module>> {
        let name = extract_modulename(mod_path)?;
        let native = self.map.get(&name).cloned();
        let hosted = self.find_legacy(mod_path, &name);
        match (native, hosted) {
            (Some(native), Some(hosted)) if !self.legacy.prefer.contains(&name) => {
                Some(Arc::new(crate::hosted::Fallback { native, hosted }))
            }
            (_, Some(hosted)) => Some(Arc::new(hosted)),
            (native, None) => native,
        }
    }
}

/// Seconds since the Unix epoch.
pub type Clock = fn() -> u64;

fn system_clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Receives one line per stack walk: the case in the text form of
/// [`crate::model`], a tab, and what the evaluator computed.
pub type EvalSink = Arc<dyn Fn(&str) + Send + Sync>;

pub struct Host {
    pub conf: ConfDirs,
    pub paths: Paths,
    pub modules: Registry,
    pub log: Arc<dyn Logger>,
    pub now: Clock,
    /// Which kinds of password hash pam_unix goes by.
    pub hashes: crate::crypt::Schemes,
    /// If set, every stack walk is written here so that the Lean model can
    /// replay it (`oxipamd --eval-log`). Return values only; no items, no
    /// secrets.
    pub eval_log: Option<EvalSink>,
}

impl Host {
    pub fn new(conf: ConfDirs, paths: Paths, modules: Registry, log: Arc<dyn Logger>) -> Host {
        Host { conf, paths, modules, log, now: system_clock, hashes: crate::crypt::Schemes::all(), eval_log: None }
    }
}
