//! pam_systemd against a stand-in for systemd-logind: what the engine asks
//! logind for, and what the session gets back.
//!
//! The stand-in checks the shape of the conversation, not logind's
//! behaviour; the NixOS VM test compares with the real thing.

use oxipam_client::typed::{Pam, Prompt};
use oxipam_core::config::ConfDirs;
use oxipam_core::host::{Host, Paths};
use oxipam_core::json::{self, Value};
use oxipam_core::log::MemLogger;
use oxipam_core::modules;
use oxipam_daemon::{Limits, Server};
use oxipam_proto::Secret;
use oxipam_proto::wire::Effect;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;

/// Answers nothing; keeps the log lines the modules send to the caller.
#[derive(Default)]
struct Quiet {
    logs: Vec<String>,
}

impl Prompt for Quiet {
    fn ask(&mut self, _: &str, _: bool) -> Option<Secret> {
        None
    }
    fn show(&mut self, _: &str, _: bool) {}
    fn log(&mut self, _level: u8, line: &str) {
        self.logs.push(line.to_owned());
    }
}

fn write(p: &Path, body: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

/// A user id for "alice" whose runtime directory this test can create:
/// 1000 when running as root (root can chown), else the test's own.
fn alice_uid() -> u32 {
    match rustix::process::getuid().as_raw() {
        0 => 1000,
        me => me,
    }
}

struct Fixture {
    root: PathBuf,
    socket: PathBuf,
    log: Arc<MemLogger>,
}

fn fixture(tag: &str, logind_running: bool) -> Fixture {
    let root = std::env::temp_dir().join(format!("oxipam-logind-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let uid = alice_uid();
    write(&root.join("etc/passwd"), &format!("root:x:0:0:root:/root:/bin/sh\nalice:x:{uid}:{uid}:Alice:/home/alice:/bin/sh\n"));
    write(&root.join("etc/group"), &format!("root:x:0:\nalice:x:{uid}:\n"));
    write(
        &root.join("etc/pam.d/svc"),
        "auth required pam_permit.so\naccount required pam_permit.so\nsession required pam_systemd.so debug\n",
    );
    if logind_running {
        std::fs::create_dir_all(root.join("run/systemd/seats")).unwrap();
    } else {
        std::fs::create_dir_all(root.join("run/systemd")).unwrap();
    }
    let rt = root.join("run/user/alice");
    std::fs::create_dir_all(&rt).unwrap();
    if rustix::process::getuid().is_root() {
        std::os::unix::fs::chown(&rt, Some(uid), Some(uid)).unwrap();
    }

    let log = Arc::new(MemLogger::default());
    let conf = ConfDirs { dirs: vec![root.join("etc/pam.d")], ..ConfDirs::system() };
    // The real /proc: the module reads the test's own environment and the
    // kernel's capability count from it.
    let paths = Paths { proc: PathBuf::from("/proc"), ..Paths::under(&root) };
    let host = Arc::new(Host::new(conf, paths, modules::builtin(), log.clone()));
    let socket = root.join("pamd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = Server::new(host, Limits::default());
    std::thread::spawn(move || server.serve(listener));
    Fixture { root, socket, log }
}

/// Answer one Varlink call per reply; return the calls.
fn fake_logind(root: &Path, replies: Vec<String>) -> JoinHandle<Vec<Value>> {
    let listener = UnixListener::bind(root.join("run/systemd/io.systemd.Login")).unwrap();
    std::thread::spawn(move || {
        let mut seen = Vec::new();
        for reply in replies {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while s.read(&mut b).unwrap() == 1 && b[0] != 0 {
                req.push(b[0]);
            }
            seen.push(json::parse(&req).unwrap());
            s.write_all(reply.as_bytes()).unwrap();
            s.write_all(&[0]).unwrap();
        }
        seen
    })
}

fn env_of(env: &[Vec<u8>], name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    env.iter().find_map(|e| std::str::from_utf8(e).ok()?.strip_prefix(&prefix).map(str::to_owned))
}

#[test]
fn session_is_registered_for_the_caller_and_released() {
    let fx = fixture("ok", true);
    let uid = alice_uid();
    let rt = fx.root.join("run/user/alice");
    let created = format!(
        r#"{{"parameters":{{"Id":"42","RuntimePath":"{}","UID":{uid},"Seat":"seat0","VTNr":2,"Type":"tty","Class":"user"}}}}"#,
        rt.display()
    );
    let logind = fake_logind(&fx.root, vec![created]);

    let mut p = Quiet::default();
    let mut pam = Pam::start_at(&fx.socket, "svc", Some("alice")).unwrap().without_audit();
    pam.set_tty("/dev/tty2");
    let pam = pam.authenticate(&mut p).unwrap().acct_mgmt(&mut p).unwrap();
    let mut session = pam.open_session(&mut p).unwrap_or_else(|f| panic!("{:?}: {:?}", f.error, fx.log.take()));

    let env = session.env().to_vec();
    assert_eq!(env_of(&env, "XDG_SESSION_ID").as_deref(), Some("42"));
    assert_eq!(env_of(&env, "XDG_SESSION_TYPE").as_deref(), Some("tty"));
    assert_eq!(env_of(&env, "XDG_SEAT").as_deref(), Some("seat0"));
    assert_eq!(env_of(&env, "XDG_VTNR").as_deref(), Some("2"));
    assert_eq!(env_of(&env, "HOME").as_deref(), Some("/home/alice"));
    assert_eq!(env_of(&env, "XDG_RUNTIME_DIR"), Some(rt.display().to_string()));
    // No bus socket in the runtime directory, so no bus address.
    assert_eq!(env_of(&env, "DBUS_SESSION_BUS_ADDRESS"), None);
    // A regular user on a seat may keep CAP_WAKE_ALARM; system users not.
    let class = env_of(&env, "XDG_SESSION_CLASS").unwrap();
    let effects = session.take_effects();
    if (1000..60578).contains(&uid) {
        assert_eq!(class, "user");
        assert_eq!(effects, [Effect::SetAmbientCaps { mask: 1 << 35 }]);
    } else {
        assert_eq!(class, "user-light");
        assert_eq!(effects, []);
    }

    // Releasing the session is for the application to do: logind takes it
    // only from a process inside the session.
    let (mut pam, closed) = session.close(&mut p);
    assert_eq!(closed.unwrap(), 0);
    assert_eq!(pam.take_effects(), [Effect::ReleaseLogindSession { id: b"42".to_vec() }]);
    pam.end();

    let calls = logind.join().unwrap();
    let create = &calls[0];
    assert_eq!(create.get("method").and_then(Value::as_str), Some("io.systemd.Login.CreateSession"));
    let params = create.get("parameters").unwrap();
    assert_eq!(params.get("UID").and_then(Value::as_u64), Some(u64::from(uid)));
    assert_eq!(params.get("Service").and_then(Value::as_str), Some("svc"));
    assert_eq!(params.get("Type").and_then(Value::as_str), Some("tty"));
    assert_eq!(params.get("Class").and_then(Value::as_str), Some(class.replace('-', "_").as_str()));
    assert_eq!(params.get("TTY").and_then(Value::as_str), Some("tty2"));
    assert_eq!(params.get("Remote"), Some(&Value::Bool(false)));
    assert_eq!(params.get("Seat"), None);
    // The session belongs to the process that called, not to the daemon:
    // here both are this test, so compare with the process id directly.
    let pid = params.get("PID").unwrap();
    let pid_number = pid.as_u64().or_else(|| pid.get("pid").and_then(Value::as_u64));
    assert_eq!(pid_number, Some(u64::from(std::process::id())));
    if let Some(id) = pid.get("pidfdId") {
        assert!(id.as_u64().is_some_and(|n| n > 0));
        assert_eq!(pid.get("bootId").and_then(Value::as_str).map(str::len), Some(32));
    }

    assert_eq!(calls.len(), 1);
}

#[test]
fn already_in_a_session_is_not_an_error() {
    let fx = fixture("member", true);
    let logind = fake_logind(&fx.root, vec![r#"{"error":"io.systemd.Login.AlreadySessionMember"}"#.to_owned()]);
    let mut p = Quiet::default();
    let pam = Pam::start_at(&fx.socket, "svc", Some("alice")).unwrap().without_audit();
    let pam = pam.authenticate(&mut p).unwrap().acct_mgmt(&mut p).unwrap();
    let session = pam.open_session(&mut p).unwrap();
    let env = session.env().to_vec();
    assert_eq!(env_of(&env, "XDG_SESSION_ID"), None);
    assert_eq!(env_of(&env, "HOME").as_deref(), Some("/home/alice"));
    // Nothing to release.
    let (mut pam, closed) = session.close(&mut p);
    assert_eq!(closed.unwrap(), 0);
    assert_eq!(pam.take_effects(), []);
    assert_eq!(logind.join().unwrap().len(), 1);
}

#[test]
fn logind_refusing_fails_the_session() {
    let fx = fixture("refuse", true);
    let logind = fake_logind(&fx.root, vec![r#"{"error":"io.systemd.Login.NoSuchSeat","parameters":{}}"#.to_owned()]);
    let mut p = Quiet::default();
    let pam = Pam::start_at(&fx.socket, "svc", Some("alice")).unwrap().without_audit();
    let pam = pam.authenticate(&mut p).unwrap().acct_mgmt(&mut p).unwrap();
    let failed = pam.open_session(&mut p).unwrap_err();
    assert_eq!(format!("{:?}", failed.error), format!("Code({})", oxipam_proto::PamCode::ServiceErr.as_i32()));
    logind.join().unwrap();
    // The caller is privileged, so the module's lines go to the caller,
    // in Linux-PAM's form, and the daemon's own log stays empty of them.
    assert!(
        p.logs.iter().any(|l| l.starts_with("pam_systemd(svc:session): ") && l.contains("CreateSession failed: io.systemd.Login.NoSuchSeat")),
        "{:?}",
        p.logs
    );
    assert!(fx.log.take().iter().all(|(_, m)| !m.contains("pam_systemd")));
}

#[test]
fn without_logind_only_the_environment_is_set() {
    let fx = fixture("nologind", false);
    let mut p = Quiet::default();
    let pam = Pam::start_at(&fx.socket, "svc", Some("alice")).unwrap().without_audit();
    let pam = pam.authenticate(&mut p).unwrap().acct_mgmt(&mut p).unwrap();
    let session = pam.open_session(&mut p).unwrap();
    let env = session.env().to_vec();
    assert_eq!(env_of(&env, "XDG_SESSION_ID"), None);
    assert_eq!(env_of(&env, "XDG_RUNTIME_DIR"), None);
    assert_eq!(env_of(&env, "HOME").as_deref(), Some("/home/alice"));
    assert!(p.logs.iter().any(|l| l.contains("logind is not running")), "{:?}", p.logs);
}
