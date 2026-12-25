//! oxipamd: command line and socket setup.
#![forbid(unsafe_code)]

use oxipam_core::crypt::Schemes;
use oxipam_core::config::{ConfDirs, Flavor};
use oxipam_core::host::{Host, Paths};
use oxipam_core::log::{Logger, Prio, StderrLogger, SyslogLogger};
use oxipam_core::modules;
use oxipam_daemon::{Limits, Server};
use oxipam_proto::consts::DEFAULT_SOCKET;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const USAGE: &str = "\
oxipamd - the oxipam daemon

USAGE: oxipamd [OPTIONS]

  --socket PATH        listen here (default /run/oxipam/pamd.sock)
  --config FILE        read options from FILE first, one argument per line
                       (empty lines and lines starting with # are skipped)
  --stdio              serve the one connection on standard input, then
                       exit. This is how a root program gets a private
                       engine when the system daemon cannot be reached.
                       Reads /etc/oxipam/oxipamd.conf if it exists and no
                       --config is given; logs to the system log.
  --conf-dir DIR       search DIR for service files; repeatable
                       (default /etc/pam.d, then /usr/lib/pam.d)
  --module-dir DIR     prefix for relative module paths (default /lib/security/)
  --root DIR           read account and policy files below DIR instead of /
  --vendor-dir DIR     where the configuration files are that came with the
                       modules, for those that are not in /etc
  --flavor NAME        upstream (default) or debian: imitate that libpam
                       where distributions patch it (see docs/DESIGN.md)
  --no-enforce-delay   do not apply the failure delay for non-root callers
  --log-in-daemon      log what modules say here, under this program's name,
                       instead of handing it to the (privileged) caller to
                       log as Linux-PAM's modules do from inside it
  --modhost PROGRAM    run modules that have no native port in this helper
                       (oxipam-modhost); without it such modules fail
  --modhost-socket PATH
                       ask for helpers here, where the service manager
                       starts one per connection, instead of starting them;
                       if nobody answers, start them after all
  --legacy-dir DIR     where to look for pam_x.so files (repeatable)
  --prefer-legacy A,B  run these modules from their .so although a native
                       port exists
  --helper-sandbox X   on (default): the helper gives up what the C modules
                       of a service have no use for; off: it keeps all
  --hash-schemes A,B   the kinds of password hash pam_unix goes by, by
                       their ids (y,2b,6); default: all it knows. For a
                       system whose libcrypt was built without some
  --eval-log FILE      append every stack walk to FILE, for replay by the
                       Lean model (return values only, nothing secret)
  --list-modules       print the native modules and exit
  --debug              log debug messages
  -h, --help           this text

The daemon binds the socket itself. systemd socket activation would need
one `unsafe` call to adopt the inherited descriptor, and this binary has
none.
";

struct Opts {
    socket: PathBuf,
    conf_dirs: Vec<PathBuf>,
    module_dir: String,
    root: PathBuf,
    flavor: Flavor,
    enforce_delay: bool,
    log_in_daemon: bool,
    eval_log: Option<PathBuf>,
    modhost: Option<PathBuf>,
    modhost_socket: Option<PathBuf>,
    legacy_dirs: Vec<PathBuf>,
    prefer_legacy: Vec<String>,
    no_sandbox: bool,
    hashes: Schemes,
    vendor: Option<PathBuf>,
    debug: bool,
    list_modules: bool,
    stdio: bool,
}

/// The arguments in a configuration file: one per line.
fn config_args(path: &Path) -> Result<Vec<String>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_owned).collect())
}

/// The command line, with the configuration file's arguments in front so
/// that the command line wins.
fn all_args() -> Result<Vec<String>, String> {
    let cli: Vec<String> = std::env::args().skip(1).collect();
    let mut config = None;
    let mut rest = Vec::new();
    let mut it = cli.into_iter();
    while let Some(a) = it.next() {
        if a == "--config" {
            config = Some(PathBuf::from(it.next().ok_or("--config needs a value")?));
        } else {
            rest.push(a);
        }
    }
    let mut args = match config {
        Some(path) => config_args(&path)?,
        None => {
            let default = Path::new(oxipam_proto::consts::DEFAULT_CONFIG);
            if rest.iter().any(|a| a == "--stdio") && default.exists() { config_args(default)? } else { Vec::new() }
        }
    };
    if args.iter().any(|a| a == "--config") {
        return Err("--config inside a configuration file".into());
    }
    args.extend(rest);
    Ok(args)
}

fn parse_args() -> Result<Opts, String> {
    let mut o = Opts {
        socket: PathBuf::from(DEFAULT_SOCKET),
        conf_dirs: Vec::new(),
        module_dir: "/lib/security/".into(),
        root: PathBuf::from("/"),
        flavor: Flavor::Upstream,
        enforce_delay: true,
        log_in_daemon: false,
        eval_log: None,
        modhost: None,
        modhost_socket: None,
        legacy_dirs: Vec::new(),
        prefer_legacy: Vec::new(),
        no_sandbox: false,
        hashes: Schemes::all(),
        vendor: None,
        debug: false,
        list_modules: false,
        stdio: false,
    };
    let mut args = all_args()?.into_iter();
    while let Some(a) = args.next() {
        let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "--socket" => o.socket = PathBuf::from(value("--socket")?),
            "--conf-dir" => o.conf_dirs.push(PathBuf::from(value("--conf-dir")?)),
            "--module-dir" => {
                let mut d = value("--module-dir")?;
                if !d.ends_with('/') {
                    d.push('/');
                }
                o.module_dir = d;
            }
            "--root" => o.root = PathBuf::from(value("--root")?),
            "--vendor-dir" => o.vendor = Some(PathBuf::from(value("--vendor-dir")?)),
            "--flavor" => {
                o.flavor = match value("--flavor")?.as_str() {
                    "upstream" => Flavor::Upstream,
                    "debian" => Flavor::Debian,
                    other => return Err(format!("unknown flavor {other}")),
                }
            }
            "--no-enforce-delay" => o.enforce_delay = false,
            "--log-in-daemon" => o.log_in_daemon = true,
            "--eval-log" => o.eval_log = Some(PathBuf::from(value("--eval-log")?)),
            "--modhost" => o.modhost = Some(PathBuf::from(value("--modhost")?)),
            "--modhost-socket" => o.modhost_socket = Some(PathBuf::from(value("--modhost-socket")?)),
            "--legacy-dir" => o.legacy_dirs.push(PathBuf::from(value("--legacy-dir")?)),
            "--helper-sandbox" => {
                o.no_sandbox = match value("--helper-sandbox")?.as_str() {
                    "on" => false,
                    "off" => true,
                    other => return Err(format!("--helper-sandbox takes on or off, not {other}")),
                }
            }
            "--hash-schemes" => {
                let ids = value("--hash-schemes")?;
                o.hashes = Schemes::only(ids.split(',').filter(|s| !s.is_empty()).map(str::to_owned));
            }
            "--prefer-legacy" => {
                o.prefer_legacy.extend(value("--prefer-legacy")?.split(',').filter(|s| !s.is_empty()).map(str::to_owned));
            }
            "--debug" => o.debug = true,
            "--stdio" => o.stdio = true,
            "--list-modules" => o.list_modules = true,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(o)
}

fn bind(path: &Path) -> std::io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // A stale socket from a previous run would make bind fail.
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::FileTypeExt;
        if meta.file_type().is_socket() {
            std::fs::remove_file(path)?;
        }
    }
    let listener = UnixListener::bind(path)?;
    // Everyone may connect; what they may ask for is decided per request
    // from their kernel-reported credentials.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(o) => o,
        Err(msg) => {
            if msg.is_empty() {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            eprintln!("oxipamd: {msg}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let mut registry = modules::builtin();
    registry.legacy.program = opts.modhost.clone();
    // A private engine is what is left when services do not answer, and it
    // has no limits of its own that a helper would have to escape.
    registry.legacy.socket = opts.modhost_socket.clone().filter(|_| !opts.stdio);
    registry.legacy.dirs = opts.legacy_dirs.clone();
    registry.legacy.no_sandbox = opts.no_sandbox;
    registry.legacy.prefer = opts.prefer_legacy.iter().cloned().collect();
    if opts.list_modules {
        for name in registry.names() {
            println!("{name}");
        }
        return ExitCode::SUCCESS;
    }

    let max = if opts.debug { Prio::Debug } else { Prio::Info };
    let log: Arc<dyn Logger> = if opts.stdio {
        // Standard error belongs to the program that started us.
        match SyslogLogger::new(Path::new("/dev/log"), "oxipamd", max) {
            Ok(l) => Arc::new(l),
            Err(_) => Arc::new(oxipam_core::log::NullLogger),
        }
    } else {
        Arc::new(StderrLogger { max })
    };
    let mut conf = ConfDirs::system();
    if !opts.conf_dirs.is_empty() {
        conf.dirs = opts.conf_dirs.clone();
    }
    conf.module_dir = opts.module_dir.clone();
    conf.flavor = opts.flavor;
    let mut host = Host::new(conf, Paths { vendor: opts.vendor.clone(), ..Paths::under(&opts.root) }, registry, Arc::clone(&log));
    host.hashes = opts.hashes.clone();
    if let Some(path) = &opts.eval_log {
        match std::fs::OpenOptions::new().create(true).append(true).open(path) {
            Ok(file) => {
                let file = std::sync::Mutex::new(file);
                host.eval_log = Some(Arc::new(move |line: &str| {
                    use std::io::Write;
                    if let Ok(mut f) = file.lock() {
                        let _ = writeln!(f, "{line}");
                    }
                }));
            }
            Err(e) => {
                eprintln!("oxipamd: cannot open {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        }
    }
    let host = Arc::new(host);

    if opts.stdio {
        use std::os::fd::AsFd;
        // Descriptor 0 is one end of a socket pair made by the caller.
        let stream = match std::io::stdin().as_fd().try_clone_to_owned() {
            Ok(fd) => std::os::unix::net::UnixStream::from(fd),
            Err(e) => {
                log.log(Prio::Err, &format!("cannot take over standard input: {e}"));
                return ExitCode::FAILURE;
            }
        };
        log.log(Prio::Notice, "private engine started: the system daemon was not reachable");
        let limits = Limits { enforce_delay: opts.enforce_delay, log_to_client: !opts.log_in_daemon, ..Limits::default() };
        Server::new(host, limits).serve_one(stream);
        return ExitCode::SUCCESS;
    }

    let listener = match bind(&opts.socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("oxipamd: cannot listen on {}: {e}", opts.socket.display());
            return ExitCode::FAILURE;
        }
    };
    log.log(Prio::Info, &format!("oxipamd listening on {}", opts.socket.display()));

    let limits = Limits { enforce_delay: opts.enforce_delay, log_to_client: !opts.log_in_daemon, ..Limits::default() };
    let server = Server::new(host, limits);
    match server.serve(listener) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("oxipamd: {e}");
            ExitCode::FAILURE
        }
    }
}
