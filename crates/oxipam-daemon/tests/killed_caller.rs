//! A caller that is killed while its call runs. systemd does this to its
//! `(sd-pam)` helper within moments of asking it to close the session.
//! What the call did is logged all the same, and in the caller's name.

use oxipam_core::config::ConfDirs;
use oxipam_core::host::{Host, Paths};
use oxipam_core::log::MemLogger;
use oxipam_core::modules;
use oxipam_daemon::{Limits, Server};
use oxipam_proto::Op;
use oxipam_proto::wire::{self, Reply, Request, State};
use std::io::{Read, Write};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::sync::Arc;
use std::time::Duration;

fn send(s: &mut UnixStream, req: &Request) {
    wire::write_frame(s, req.encode().unwrap().as_slice()).unwrap();
}

/// The next reply that is not a log line.
fn answer(s: &mut UnixStream) -> Reply {
    loop {
        let frame = wire::read_frame(&mut *s).unwrap().expect("the daemon hung up");
        match Reply::decode(frame.payload()).unwrap() {
            Reply::Log { .. } => {}
            Reply::Apply { effects } => send(s, &Request::Applied { results: vec![0; effects.len()] }),
            reply => return reply,
        }
    }
}

#[test]
fn a_killed_callers_close_is_logged_in_its_name() {
    let comm = std::fs::read_to_string("/proc/self/comm").unwrap();
    close_as_a_dead_caller("comm", None, comm.trim_end());
    // The name on a claimed socket is there when /proc no longer is.
    let me = std::process::id();
    close_as_a_dead_caller("claimed", Some(format!("oxipam-heir {me} 1f (sd-pam)")), "(sd-pam)");
    // Not when another process left it.
    close_as_a_dead_caller("other", Some(format!("oxipam-heir {} 1f sshd", me + 1)), comm.trim_end());
}

fn close_as_a_dead_caller(tag: &str, claim: Option<String>, signed: &str) {
    if !rustix::process::geteuid().is_root() {
        eprintln!("skipped: only root may open a session");
        return;
    }
    let root = std::env::temp_dir().join(format!("oxipam-killed-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("etc/pam.d")).unwrap();
    std::fs::write(root.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n").unwrap();
    std::fs::write(root.join("etc/group"), "root:x:0:\nalice:x:1000:\n").unwrap();
    std::fs::write(
        root.join("etc/pam.d/svc"),
        "account required pam_permit.so\nsession required pam_unix.so\nsession required pam_loginuid.so\nsession required pam_systemd.so\n",
    )
    .unwrap();

    // A logind that hands out one session, so that closing it has an effect
    // for the caller to carry out.
    let rt = root.join("run/user/alice");
    std::fs::create_dir_all(&rt).unwrap();
    std::os::unix::fs::chown(&rt, Some(1000), Some(1000)).unwrap();
    std::fs::create_dir_all(root.join("run/systemd/seats")).unwrap();
    let logind = UnixListener::bind(root.join("run/systemd/io.systemd.Login")).unwrap();
    let created = format!(r#"{{"parameters":{{"Id":"7","RuntimePath":"{}","UID":1000}}}}"#, rt.display());
    std::thread::spawn(move || {
        let (mut s, _) = logind.accept().unwrap();
        let mut b = [0u8; 1];
        while s.read(&mut b).unwrap() == 1 && b[0] != 0 {}
        s.write_all(created.as_bytes()).unwrap();
        s.write_all(&[0]).unwrap();
    });

    let syslog = UnixDatagram::bind(root.join("log")).unwrap();
    syslog.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let own_log = Arc::new(MemLogger::default());
    let conf = ConfDirs { dirs: vec![root.join("etc/pam.d")], ..ConfDirs::system() };
    let host = Arc::new(Host::new(conf, Paths { proc: "/proc".into(), ..Paths::under(&root) }, modules::builtin(), own_log.clone()));
    let listener = UnixListener::bind(root.join("sock")).unwrap();
    let server = Server::new(host, Limits { syslog: root.join("log"), ..Limits::default() });
    std::thread::spawn(move || server.serve(listener));

    let mut s = UnixStream::connect(root.join("sock")).unwrap();
    if let Some(name) = claim {
        let name = rustix::net::SocketAddrUnix::new_abstract_name(name.as_bytes()).unwrap();
        rustix::net::bind(&s, &name).unwrap();
    }
    send(&mut s, &Request::Hello { version: wire::VERSION, ruid: 0, rgid: 0 });
    answer(&mut s);
    send(&mut s, &Request::Start { service: b"svc".to_vec(), user: Some(b"alice".to_vec()), confdir: None });
    let mut state: State = match answer(&mut s) {
        Reply::Started { state, .. } => state,
        other => panic!("{other:?}"),
    };
    for op in [Op::AcctMgmt, Op::OpenSession] {
        send(&mut s, &Request::Call { op, flags: 0, state: state.clone() });
        match answer(&mut s) {
            Reply::Result { code: 0, state: new, .. } => state = new,
            other => panic!("{op:?}: {other:?}"),
        }
    }

    assert!(state.env.contains(&b"XDG_SESSION_ID=7".to_vec()), "{:?}", state.env);

    // From here nothing can be delivered to the caller, as if it were dead.
    s.shutdown(std::net::Shutdown::Read).unwrap();
    send(&mut s, &Request::Call { op: Op::CloseSession, flags: 0, state });

    let mut buf = [0u8; 4096];
    let n = syslog.recv(&mut buf).expect("nothing was logged");
    assert_eq!(
        String::from_utf8_lossy(&buf[..n]),
        format!("<86>{signed}[{}]: pam_unix(svc:session): session closed for user alice", std::process::id()),
    );
    // And nothing about effects that a dead process could not carry out.
    syslog.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    assert!(syslog.recv(&mut buf).is_err(), "{}", String::from_utf8_lossy(&buf));
    assert!(own_log.take().iter().all(|(_, m)| !m.contains("session closed")));
    let _ = std::fs::remove_dir_all(&root);
}
