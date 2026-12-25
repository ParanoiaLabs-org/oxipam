//! End to end without any C: typed client -> socket -> daemon -> pam_unix
//! against account files in a temporary directory.

use oxipam_client::typed::{Pam, PamError, Prompt};
use oxipam_core::config::ConfDirs;
use oxipam_core::host::{Host, Paths};
use oxipam_core::log::MemLogger;
use oxipam_core::modules;
use oxipam_daemon::{Limits, Server};
use oxipam_proto::{PamCode, Secret};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const HASH: &str = "$6$abcdefgh$yIZAF3gQPvtKZO/9qOJKffAKKbtS3ef3qmwyugk4uWVjX8YZf/GV3A8SkFxEPY0T56CcilGrHKLffBsp6dLMG.";

struct Fixture {
    socket: PathBuf,
    log: Arc<MemLogger>,
    server: Arc<Server>,
    _root: PathBuf,
}

fn write(p: &Path, body: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

fn fixture(tag: &str, service_file: &str) -> Fixture {
    let root = std::env::temp_dir().join(format!("oxipam-e2e-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    write(
        &root.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Alice:/home/alice:/bin/sh\nlocked:x:1001:1001::/home/l:/bin/sh\nold:x:1002:1002::/home/o:/bin/sh\n",
    );
    write(
        &root.join("etc/shadow"),
        &format!("root:*:19000:0:99999:7:::\nalice:{HASH}:19000:0:99999:7:::\nlocked:!{HASH}:19000:0:99999:7:::\nold:{HASH}:19000:0:99999:7::19001:\n"),
    );
    write(&root.join("etc/group"), "root:x:0:\nalice:x:1000:\n");
    write(&root.join("etc/pam.d/svc"), service_file);
    write(&root.join("etc/pam.d/other"), "auth required pam_deny.so\naccount required pam_deny.so\nsession required pam_deny.so\npassword required pam_deny.so\n");

    let log = Arc::new(MemLogger::default());
    let conf = ConfDirs { dirs: vec![root.join("etc/pam.d")], ..ConfDirs::system() };
    let host = Arc::new(Host::new(conf, Paths::under(&root), modules::builtin(), log.clone()));
    let socket = root.join("pamd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = Server::new(host, Limits::default());
    let s2 = Arc::clone(&server);
    std::thread::spawn(move || s2.serve(listener));
    Fixture { socket, log, server, _root: root }
}

struct Script {
    password: &'static str,
    shown: Vec<String>,
    asked: Vec<String>,
    /// What the modules logged, which a privileged caller gets to write
    /// down itself.
    logs: Vec<String>,
}

impl Script {
    fn new(password: &'static str) -> Script {
        Script { password, shown: Vec::new(), asked: Vec::new(), logs: Vec::new() }
    }
}

impl Prompt for Script {
    fn ask(&mut self, prompt: &str, _echo: bool) -> Option<Secret> {
        self.asked.push(prompt.to_owned());
        Some(Secret::from_slice(self.password.as_bytes()))
    }
    fn show(&mut self, text: &str, _is_error: bool) {
        self.shown.push(text.to_owned());
    }
    fn log(&mut self, _level: u8, line: &str) {
        self.logs.push(line.to_owned());
    }
}

const STACK: &str = "\
auth     required pam_unix.so nodelay
account  required pam_unix.so
session  required pam_unix.so
session  required pam_loginuid.so
session  optional pam_umask.so umask=027
";

fn code(e: &PamError) -> i32 {
    match e {
        PamError::Code(c) => *c,
        PamError::Transport(t) => panic!("transport error: {t}"),
    }
}

#[test]
fn full_login_and_logout() {
    let fx = fixture("login", STACK);
    let mut p = Script::new("correct horse");
    let pam = Pam::start_at(&fx.socket, "svc", Some("alice")).unwrap().without_audit();
    let pam = pam.authenticate(&mut p).unwrap();
    assert_eq!(p.asked, ["Password: "]);
    let pam = pam.acct_mgmt(&mut p).unwrap();
    let mut session = pam.open_session(&mut p).unwrap();
    let effects = session.take_effects();
    use oxipam_proto::wire::Effect;
    assert_eq!(effects, [Effect::SetLoginUid { uid: 1000 }, Effect::SetUmask { mode: 0o027 }]);
    assert_eq!(fx.server.transactions(), 1);
    let (pam, closed) = session.close(&mut p);
    assert_eq!(closed.unwrap(), 0);
    pam.end();
    // The daemon forgets the transaction once its last connection is gone.
    for _ in 0..100 {
        if fx.server.transactions() == 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(fx.server.transactions(), 0);
    // The lines Linux-PAM's modules would have logged from inside the
    // application reach the application, word for word.
    assert!(
        p.logs.iter().any(|l| l.starts_with("pam_unix(svc:session): session opened for user alice(uid=1000) by ")),
        "{:?}",
        p.logs
    );
    assert!(p.logs.contains(&"pam_unix(svc:session): session closed for user alice".to_owned()), "{:?}", p.logs);
    assert!(fx.log.take().iter().all(|(_, m)| !m.contains("pam_unix")));
}

#[test]
fn wrong_password_locked_and_unknown() {
    let fx = fixture("deny", STACK);

    let mut p = Script::new("wrong");
    let failed = Pam::start_at(&fx.socket, "svc", Some("alice")).unwrap().without_audit().authenticate(&mut p).unwrap_err();
    assert_eq!(code(&failed.error), PamCode::AuthErr.as_i32());
    // Same handle, right password: still possible (login retries).
    let mut p = Script::new("correct horse");
    assert!(failed.pam.authenticate(&mut p).is_ok());

    let mut p = Script::new("correct horse");
    let failed = Pam::start_at(&fx.socket, "svc", Some("locked")).unwrap().without_audit().authenticate(&mut p).unwrap_err();
    assert_eq!(code(&failed.error), PamCode::AuthErr.as_i32());

    let failed = Pam::start_at(&fx.socket, "svc", Some("nobody-here")).unwrap().without_audit().authenticate(&mut p).unwrap_err();
    assert_eq!(code(&failed.error), PamCode::UserUnknown.as_i32());
}

#[test]
fn three_failures_in_one_transaction_is_maxtries() {
    let fx = fixture("maxtries", STACK);
    let mut p = Script::new("wrong");
    let pam = Pam::start_at(&fx.socket, "svc", Some("alice")).unwrap().without_audit();
    let f = pam.authenticate(&mut p).unwrap_err();
    assert_eq!(code(&f.error), PamCode::AuthErr.as_i32());
    let f = f.pam.authenticate(&mut p).unwrap_err();
    assert_eq!(code(&f.error), PamCode::AuthErr.as_i32());
    let f = f.pam.authenticate(&mut p).unwrap_err();
    assert_eq!(code(&f.error), PamCode::Maxtries.as_i32());

    // One line for the first failure; the rest are summed up when the
    // transaction ends, as pam_unix does ("PAM 2 more ...").
    let failures: Vec<&String> = p.logs.iter().filter(|l| l.contains("authentication failure")).collect();
    assert_eq!(failures.len(), 1, "{:?}", p.logs);
    assert!(failures[0].starts_with("pam_unix(svc:auth): authentication failure; logname="), "{failures:?}");
    assert!(failures[0].ends_with(" tty= ruser= rhost=  user=alice"), "{failures:?}");
    p.logs.clear();
    f.pam.end_with(&mut p);
    assert_eq!(p.logs.len(), 1, "{:?}", p.logs);
    assert!(p.logs[0].starts_with("PAM 2 more authentication failures; logname="), "{:?}", p.logs);
    assert!(p.logs[0].ends_with(" tty= ruser= rhost=  user=alice"), "{:?}", p.logs);
}

#[test]
fn expired_account_is_refused_with_a_message() {
    let fx = fixture("expired", STACK);
    let mut p = Script::new("correct horse");
    let pam = Pam::start_at(&fx.socket, "svc", Some("old")).unwrap().without_audit().authenticate(&mut p).unwrap();
    let failed = pam.acct_mgmt(&mut p).unwrap_err();
    assert_eq!(code(&failed.error), PamCode::AcctExpired.as_i32());
    assert_eq!(p.shown, ["Your account has expired; please contact your system administrator."]);
}

#[test]
fn user_is_prompted_when_not_given() {
    let fx = fixture("prompt", STACK);
    struct Two(Vec<String>);
    impl Prompt for Two {
        fn ask(&mut self, prompt: &str, echo: bool) -> Option<Secret> {
            self.0.push(prompt.to_owned());
            Some(Secret::from_slice(if echo { b"alice" } else { b"correct horse" }))
        }
        fn show(&mut self, _: &str, _: bool) {}
    }
    let mut p = Two(Vec::new());
    let pam = Pam::start_at(&fx.socket, "svc", None).unwrap().without_audit().authenticate(&mut p).unwrap();
    assert_eq!(p.0, ["login:", "Password: "]);
    assert_eq!(pam.user(), Some(&b"alice"[..]));
}

#[test]
fn unknown_service_falls_back_to_other_and_denies() {
    let fx = fixture("other", STACK);
    let mut p = Script::new("correct horse");
    let failed = Pam::start_at(&fx.socket, "no-such-service", Some("alice")).unwrap().without_audit().authenticate(&mut p).unwrap_err();
    assert_eq!(code(&failed.error), PamCode::AuthErr.as_i32());
}

#[test]
fn service_name_cannot_escape_the_config_directory() {
    let fx = fixture("escape", STACK);
    // "../../etc/passwd" is normalised to "passwd", which has no service
    // file, so `other` (deny) applies.
    let mut p = Script::new("correct horse");
    let failed = Pam::start_at(&fx.socket, "../../etc/passwd", Some("alice")).unwrap().without_audit().authenticate(&mut p).unwrap_err();
    assert_eq!(code(&failed.error), PamCode::AuthErr.as_i32());
}
