//! What pam_keyinit and pam_loginuid ask the application to do, seen
//! through the typed client, which hands the requests over instead of
//! carrying them out. What the kernel then makes of them is the business
//! of `tests/diff/run.py`, next to the compiled modules.

use oxipam_client::typed::{Pam, PamError, Prompt};
use oxipam_core::config::ConfDirs;
use oxipam_core::host::{Host, Paths};
use oxipam_core::log::MemLogger;
use oxipam_core::modules;
use oxipam_daemon::{Limits, Server};
use oxipam_proto::wire::{Effect, KEYRING_FORCE, KEYRING_NOTE_ONLY, KEYRING_REVOKE, KEYRING_SESSION};
use oxipam_proto::{PamCode, Secret};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn write(p: &Path, body: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

/// A daemon serving one service file, with two accounts.
fn daemon(tag: &str, service_file: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("oxipam-keyinit-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    write(&root.join("etc/passwd"), "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:100:Alice:/home/alice:/bin/sh\n");
    write(&root.join("etc/group"), "root:x:0:\nusers:x:100:\n");
    write(&root.join("etc/pam.d/svc"), service_file);
    let conf = ConfDirs { dirs: vec![root.join("etc/pam.d")], ..ConfDirs::system() };
    let host = Arc::new(Host::new(conf, Paths::under(&root), modules::builtin(), Arc::new(MemLogger::default())));
    let socket = root.join("pamd.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = Server::new(host, Limits::default());
    std::thread::spawn(move || server.serve(listener));
    socket
}

/// Answers nothing and keeps what the modules log.
#[derive(Default)]
struct Quiet {
    logs: Vec<String>,
}

impl Prompt for Quiet {
    fn ask(&mut self, _: &str, _: bool) -> Option<Secret> {
        None
    }
    fn show(&mut self, _: &str, _: bool) {}
    fn log(&mut self, level: u8, line: &str) {
        self.logs.push(format!("{level} {line}"));
    }
}

fn code(e: &PamError) -> i32 {
    match e {
        PamError::Code(c) => *c,
        PamError::Transport(t) => panic!("transport error: {t}"),
    }
}

const PERMIT: &str = "auth required pam_permit.so\naccount required pam_permit.so\n";

#[test]
fn keyinit_asks_for_a_keyring_and_for_its_end() {
    let socket = daemon("ask", &format!("{PERMIT}auth required pam_keyinit.so force\nsession required pam_keyinit.so revoke debug\n"));
    let mut p = Quiet::default();
    let pam = Pam::start_at(&socket, "svc", Some("alice")).unwrap().without_audit();
    // Authenticating does nothing; the module asks to be ignored.
    let mut pam = pam.authenticate(&mut p).unwrap().acct_mgmt(&mut p).unwrap();
    assert_eq!(pam.take_effects(), []);

    // The user's uid and primary gid, and the arguments of this line.
    pam.establish_cred(&mut p).unwrap();
    assert_eq!(pam.take_effects(), [Effect::JoinSessionKeyring { uid: 1000, gid: 100, flags: KEYRING_FORCE }]);

    let mut session = pam.open_session(&mut p).unwrap();
    assert_eq!(
        session.take_effects(),
        [Effect::JoinSessionKeyring { uid: 1000, gid: 100, flags: KEYRING_REVOKE | KEYRING_SESSION }]
    );
    // Closing asks for the end of the keyring whatever its own arguments
    // are, and succeeds.
    let (mut pam, closed) = session.close(&mut p);
    assert_eq!(closed.unwrap(), 0);
    assert_eq!(pam.take_effects(), [Effect::RevokeSessionKeyring { flags: KEYRING_SESSION }]);
    assert_eq!(p.logs, [] as [String; 0]);
}

#[test]
fn keyinit_counts_a_session_it_could_not_set_up() {
    let socket = daemon("unknown", &format!("{PERMIT}session required pam_keyinit.so force revoke\n"));
    let mut p = Quiet::default();
    let pam = Pam::start_at(&socket, "svc", Some("mallory")).unwrap().without_audit();
    let pam = pam.authenticate(&mut p).unwrap().acct_mgmt(&mut p).unwrap();
    let mut failed = pam.open_session(&mut p).unwrap_err();
    assert_eq!(code(&failed.error), PamCode::UserUnknown.as_i32());
    assert_eq!(p.logs, ["5 pam_keyinit(svc:session): Unable to look up user \"mallory\""]);
    // No keyring, but the application hears of the session and of `revoke`.
    assert_eq!(
        failed.pam.take_effects(),
        [Effect::JoinSessionKeyring {
            uid: 0,
            gid: 0,
            flags: KEYRING_FORCE | KEYRING_REVOKE | KEYRING_SESSION | KEYRING_NOTE_ONLY
        }]
    );
}

#[test]
fn loginuid_asks_for_the_users_uid() {
    let socket = daemon("loginuid", &format!("{PERMIT}account required pam_loginuid.so\nsession required pam_loginuid.so\n"));
    let mut p = Quiet::default();
    let pam = Pam::start_at(&socket, "svc", Some("alice")).unwrap().without_audit();
    let mut pam = pam.authenticate(&mut p).unwrap().acct_mgmt(&mut p).unwrap();
    assert_eq!(pam.take_effects(), [Effect::SetLoginUid { uid: 1000 }]);
    let mut session = pam.open_session(&mut p).unwrap();
    assert_eq!(session.take_effects(), [Effect::SetLoginUid { uid: 1000 }]);
    // Closing does nothing.
    let (mut pam, closed) = session.close(&mut p);
    assert_eq!(closed.unwrap(), 0);
    assert_eq!(pam.take_effects(), []);
    assert_eq!(p.logs, [] as [String; 0]);
}

#[test]
fn loginuid_does_not_know_the_user() {
    let socket = daemon("nobody", &format!("{PERMIT}session required pam_loginuid.so require_auditd\n"));
    let mut p = Quiet::default();
    let pam = Pam::start_at(&socket, "svc", Some("mallory")).unwrap().without_audit();
    let pam = pam.authenticate(&mut p).unwrap().acct_mgmt(&mut p).unwrap();
    let mut failed = pam.open_session(&mut p).unwrap_err();
    assert_eq!(code(&failed.error), PamCode::SessionErr.as_i32());
    // That is the end of it: nothing is asked of the application, the
    // audit daemon included.
    assert_eq!(p.logs, ["5 pam_loginuid(svc:session): error: login user-name 'mallory' does not exist"]);
    assert_eq!(failed.pam.take_effects(), []);
}

#[test]
fn the_audit_daemon_question_is_answered_at_once() {
    let socket = daemon("auditd", &format!("{PERMIT}session required pam_loginuid.so require_auditd\n"));
    let mut p = Quiet::default();
    let pam = Pam::start_at(&socket, "svc", Some("alice")).unwrap().without_audit();
    let pam = pam.authenticate(&mut p).unwrap().acct_mgmt(&mut p).unwrap();
    // Whether this machine runs an audit daemon decides how it ends. Either
    // way the question was put to the kernel during the call and is not
    // among what is left for the application to do.
    let complaint = "3 pam_loginuid(svc:session): required running auditd not detected".to_owned();
    match pam.open_session(&mut p) {
        Ok(mut session) => {
            assert_eq!(session.take_effects(), [Effect::SetLoginUid { uid: 1000 }]);
            assert_eq!(p.logs, [] as [String; 0]);
        }
        Err(mut failed) => {
            assert_eq!(code(&failed.error), PamCode::SessionErr.as_i32());
            assert_eq!(failed.pam.take_effects(), [Effect::SetLoginUid { uid: 1000 }]);
            assert_eq!(p.logs, [complaint]);
        }
    }
}
