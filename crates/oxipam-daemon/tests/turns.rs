//! Ends that do not keep to the table of who says what when
//! (`oxipam_proto::turns`), and processes that speak for others.

use oxipam_client::conn::{Connection, Converse, Error, Trust};
use oxipam_core::config::ConfDirs;
use oxipam_core::host::{Host, Paths};
use oxipam_core::log::MemLogger;
use oxipam_core::modules;
use oxipam_daemon::{Limits, Server};
use oxipam_proto::wire::{self, ConvMsg, Effect, Reply, Request, State, TOKEN_LEN};
use oxipam_proto::{Op, Secret};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::Arc;

fn say(s: &mut UnixStream, req: &Request) {
    wire::write_frame(s, req.encode().unwrap().as_slice()).unwrap();
}

/// The next reply that is no log line, or `None` if the daemon hung up.
fn hear(s: &mut UnixStream) -> Option<Reply> {
    loop {
        let frame = wire::read_frame(&mut *s).ok()??;
        match Reply::decode(frame.payload()).unwrap() {
            Reply::Log { .. } => {}
            reply => return Some(reply),
        }
    }
}

/// A connection to a daemon of our own, whose only stack asks for the user
/// name and lets everybody in.
fn daemon(tag: &str) -> UnixStream {
    let root = std::env::temp_dir().join(format!("oxipam-turns-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("etc/pam.d")).unwrap();
    std::fs::write(root.join("etc/passwd"), "alice:x:1000:1000::/home/alice:/bin/sh\n").unwrap();
    std::fs::write(root.join("etc/pam.d/svc"), "auth required pam_permit.so\n").unwrap();
    let conf = ConfDirs { dirs: vec![root.join("etc/pam.d")], ..ConfDirs::system() };
    let paths = Paths { proc: "/proc".into(), ..Paths::under(&root) };
    let host = Arc::new(Host::new(conf, paths, modules::builtin(), Arc::new(MemLogger::default())));
    let (ours, theirs) = UnixStream::pair().unwrap();
    std::thread::spawn(move || {
        Server::new(host, Limits { syslog: root.join("log"), ..Limits::default() }).serve_one(theirs);
        let _ = std::fs::remove_dir_all(&root);
    });
    ours
}

fn hello() -> Request {
    let me = rustix::process::geteuid().as_raw();
    Request::Hello { version: wire::VERSION, ruid: me, rgid: rustix::process::getegid().as_raw() }
}

fn name() -> Request {
    Request::ConvReply { rc: 0, replies: vec![Some(Secret::from_slice(b"alice"))] }
}

/// Up to the point where the daemon waits for the user name.
fn asked(tag: &str) -> UnixStream {
    let mut s = daemon(tag);
    say(&mut s, &hello());
    assert!(matches!(hear(&mut s), Some(Reply::HelloOk { .. })));
    say(&mut s, &Request::Start { service: b"svc".to_vec(), user: None, confdir: None });
    let Some(Reply::Started { state, .. }) = hear(&mut s) else { panic!() };
    say(&mut s, &Request::Call { op: Op::Authenticate, flags: 0, state });
    assert!(matches!(hear(&mut s), Some(Reply::Conv { .. })));
    s
}

#[test]
fn a_client_out_of_turn_is_hung_up_on() {
    let start = Request::Start { service: b"svc".to_vec(), user: None, confdir: None };
    let mut s = daemon("nohello");
    say(&mut s, &start);
    assert!(hear(&mut s).is_none());

    for (tag, early) in [
        ("answer", name()),
        ("applied", Request::Applied { results: vec![0] }),
        ("hello", hello()),
    ] {
        let mut s = daemon(tag);
        say(&mut s, &hello());
        assert!(matches!(hear(&mut s), Some(Reply::HelloOk { .. })));
        say(&mut s, &early);
        assert!(hear(&mut s).is_none(), "{tag}");
    }

    // Another call instead of the answer.
    let mut s = asked("call");
    say(&mut s, &Request::Call { op: Op::AcctMgmt, flags: 0, state: State::default() });
    assert!(hear(&mut s).is_none());
}

#[test]
fn only_the_process_that_called_may_answer() {
    let mut s = asked("own");
    say(&mut s, &name());
    assert!(matches!(hear(&mut s), Some(Reply::Result { code: 0, .. })));

    // A child holds the same socket and is quicker.
    let mut s = asked("child");
    let file = std::env::temp_dir().join(format!("oxipam-turns-frame-{}", std::process::id()));
    let mut frame = Vec::new();
    wire::write_frame(&mut frame, name().encode().unwrap().as_slice()).unwrap();
    std::fs::write(&file, frame).unwrap();
    let out = OwnedFd::from(s.try_clone().unwrap());
    assert!(Command::new("cat").arg(&file).stdout(Stdio::from(out)).status().unwrap().success());
    let _ = std::fs::remove_file(&file);
    assert!(hear(&mut s).is_none(), "a child's answer was taken for the caller's");
}

/// Counts what reaches the user and the process.
#[derive(Default)]
struct Touched(u32);

impl Converse for Touched {
    fn converse(&mut self, msgs: &[ConvMsg]) -> Result<Vec<Option<Secret>>, i32> {
        self.0 += 1;
        Ok(msgs.iter().map(|_| None).collect())
    }
    fn apply(&mut self, effects: &[Effect]) -> Vec<u32> {
        self.0 += 1;
        vec![0; effects.len()]
    }
}

#[test]
fn a_daemon_out_of_turn_reaches_nobody() {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    let rogue = std::thread::spawn(move || {
        let mut say = |r: Reply| wire::write_frame(&mut theirs, r.encode().unwrap().as_slice()).unwrap();
        say(Reply::HelloOk { version: wire::VERSION });
        say(Reply::Apply { effects: vec![Effect::SetUmask { mode: 0 }] });
        say(Reply::Started { token: [0; TOKEN_LEN], state: State::default() });
        theirs
    });
    let mut c = Connection::adopt(ours, Trust::RootOrSelf).unwrap();
    assert!(matches!(c.start(b"svc", None, None), Err(Error::Protocol(_))));
    let mut touched = Touched::default();
    assert!(c.call(Op::Authenticate, 0, &State::default(), &mut touched).is_err());
    assert_eq!(touched.0, 0);
    drop(rogue.join().unwrap());
}
