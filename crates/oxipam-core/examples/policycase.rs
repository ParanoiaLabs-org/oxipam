//! Print the engine's call-order and peer-policy table: for every peer
//! (privileged or not; asking for its own account or not), state,
//! function and stack answer, the state afterwards and whether a stack
//! ran. `oxipam-model policy` (lean/Oxipam/Policy.lean) must print the same
//! 360 lines; `tests/model/policy.py` compares them. After those come 90
//! lines on what a caller may change about a transaction (`Policy.adopt`).
//!
//! This drives the real transaction (`DynTx`), not a copy of its table: a
//! scripted module stands in for every stack and counts its calls.

use oxipam_core::config::ConfDirs;
use oxipam_core::host::{Host, Paths, Registry};
use oxipam_core::log::NullLogger;
use oxipam_core::module::{Ctx, Module, NoConversation};
use oxipam_core::tx::Peer;
use oxipam_core::typestate::{DynTx, Tx};
use oxipam_proto::{Op, PamCode, ServiceName};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Answers every module function with the scripted code.
struct Scripted {
    answer: Mutex<PamCode>,
    calls: AtomicUsize,
}

impl Scripted {
    fn next(&self) -> PamCode {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.answer.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn set(&self, code: PamCode) {
        *self.answer.lock().unwrap_or_else(|e| e.into_inner()) = code;
        self.calls.store(0, Ordering::SeqCst);
    }
}

struct Handle(Arc<Scripted>);

impl Module for Handle {
    fn authenticate(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        self.0.next()
    }
    fn setcred(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        self.0.next()
    }
    fn acct_mgmt(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        self.0.next()
    }
    fn open_session(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        self.0.next()
    }
    fn close_session(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        self.0.next()
    }
    fn chauthtok(&self, _: &mut Ctx<'_>, _: u32, _: &[String]) -> PamCode {
        self.0.next()
    }
}

fn write(p: &Path, body: &str) {
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).expect("mkdir");
    }
    std::fs::write(p, body).expect("write");
}

const STATES: [&str; 5] = ["fresh", "authenticated", "password-expired", "authorized", "in-session"];
const OPS: [(Op, &str); 6] = [
    (Op::Authenticate, "authenticate"),
    (Op::Setcred, "setcred"),
    (Op::AcctMgmt, "acct_mgmt"),
    (Op::OpenSession, "open_session"),
    (Op::CloseSession, "close_session"),
    (Op::Chauthtok, "chauthtok"),
];
const RESULTS: [(PamCode, &str); 3] =
    [(PamCode::Success, "success"), (PamCode::NewAuthtokReqd, "new-authtok-reqd"), (PamCode::AuthErr, "failure")];

fn main() {
    let root = std::env::temp_dir().join(format!("oxipam-policy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    write(&root.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n");
    write(
        &root.join("etc/pam.d/svc"),
        "auth required pam_script.so\naccount required pam_script.so\nsession required pam_script.so\npassword required pam_script.so\n",
    );

    let script = Arc::new(Scripted { answer: Mutex::new(PamCode::Success), calls: AtomicUsize::new(0) });
    let mut registry = Registry::empty();
    registry.insert("pam_script", Arc::new(Handle(Arc::clone(&script))));
    let conf = ConfDirs { dirs: vec![root.join("etc/pam.d")], ..ConfDirs::system() };
    let host = Arc::new(Host::new(conf, Paths::under(&root), registry, Arc::new(NullLogger)));

    // The daemon's own uid is 0 here, whoever runs this program: a peer
    // with uid 1000 is then an unprivileged one.
    let privileged = Peer::new(0, 0, 1, 0, 0, 0);
    let mut conv = NoConversation;

    for is_root in [true, false] {
        for own in [true, false] {
            for state in STATES {
                for (op, op_name) in OPS {
                    for (answer, answer_name) in RESULTS {
                        let service = ServiceName::normalise(b"svc").expect("service name");
                        let tx = Tx::start(Arc::clone(&host), privileged, service, Some("alice".to_owned()), None)
                            .expect("start");
                        let mut tx = DynTx::new(tx);

                        // Get to the starting state as a privileged peer.
                        script.set(PamCode::Success);
                        if state != "fresh" {
                            tx.call(Op::Authenticate, 0, &mut conv);
                        }
                        match state {
                            "password-expired" => {
                                script.set(PamCode::NewAuthtokReqd);
                                tx.call(Op::AcctMgmt, 0, &mut conv);
                            }
                            "authorized" | "in-session" => {
                                tx.call(Op::AcctMgmt, 0, &mut conv);
                            }
                            _ => {}
                        }
                        if state == "in-session" {
                            tx.call(Op::OpenSession, 0, &mut conv);
                        }
                        assert_eq!(tx.state_name(), state);

                        // The call under test.
                        let peer = match (is_root, own) {
                            (true, _) => privileged,
                            // alice asking for alice; bob asking for alice.
                            (false, true) => Peer::new(1000, 1000, 2, 1000, 1000, 0),
                            (false, false) => Peer::new(1001, 1001, 2, 1001, 1001, 0),
                        };
                        tx.set_peer(peer);
                        script.set(answer);
                        tx.call(op, 0, &mut conv);
                        let ran = script.calls.load(Ordering::SeqCst) > 0;
                        println!("{is_root} {own} {state} {op_name} {answer_name} -> {} {ran}", tx.state_name());
                    }
                }
            }
        }
    }

    // Who may change service, user and the rest.
    let alice = Peer::new(1000, 1000, 2, 1000, 1000, 0);
    for is_root in [true, false] {
        for privileged_use in [true, false] {
            for state in STATES {
                if !privileged_use && state == "in-session" {
                    continue;
                }
                for differs in ["nothing", "service", "user", "rest", "all"] {
                    let starter = if privileged_use { privileged } else { alice };
                    let service = ServiceName::normalise(b"svc").expect("service name");
                    let tx = Tx::start(Arc::clone(&host), starter, service, Some("alice".to_owned()), None).expect("start");
                    let mut tx = DynTx::new(tx);
                    script.set(PamCode::Success);
                    if state != "fresh" {
                        tx.call(Op::Authenticate, 0, &mut conv);
                    }
                    if state == "password-expired" {
                        script.set(PamCode::NewAuthtokReqd);
                    }
                    if !matches!(state, "fresh" | "authenticated") {
                        tx.call(Op::AcctMgmt, 0, &mut conv);
                    }
                    if state == "in-session" {
                        tx.call(Op::OpenSession, 0, &mut conv);
                    }
                    assert_eq!(tx.state_name(), state);

                    let mut said = tx.export_state();
                    if matches!(differs, "service" | "all") {
                        said.service = b"other".to_vec();
                    }
                    if matches!(differs, "user" | "all") {
                        said.user = Some(b"bob".to_vec());
                    }
                    if matches!(differs, "rest" | "all") {
                        said.tty = Some(b"tty9".to_vec());
                        said.env = vec![b"LD_PRELOAD=/tmp/x.so".to_vec()];
                    }
                    tx.set_peer(if is_root { privileged } else { alice });
                    let got = match tx.apply_client_state(&said) {
                        Err(_) => "refused".to_owned(),
                        Ok(()) => {
                            let now = tx.export_state();
                            let n = |changed: bool| if changed { 2 } else { 1 };
                            assert_eq!(now.tty.is_some(), !now.env.is_empty());
                            format!(
                                "{} {} {}",
                                n(now.service != b"svc"),
                                n(now.user.as_deref() != Some(b"alice")),
                                n(now.tty.is_some())
                            )
                        }
                    };
                    println!("{is_root} {privileged_use} {state} {differs} -> {got}");
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}
