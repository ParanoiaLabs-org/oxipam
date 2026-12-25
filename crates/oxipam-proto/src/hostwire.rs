//! The wire format between the daemon and a module host.
//!
//! A module host is a helper process that loads PAM modules written in C
//! (`.so` files) and runs them for one transaction. The daemon keeps the
//! stack, the policy and the conversation; the host only runs module code.
//!
//! Framing and field encodings are those of [`crate::wire`]. Unlike that
//! protocol this one carries the authentication tokens: C modules read and
//! set `PAM_AUTHTOK`, as they do inside an application today.

use crate::consts::Op;
use crate::secret::Secret;
use crate::talk::{self, Message, Table};
use crate::wire::{
    ConvMsg, MAX_BYTES, MAX_FRAME, MAX_LIST, Reader, State, WireError, Writer, check_len,
};
use std::os::unix::net::UnixStream;

/// Everything a module may read or change.
#[derive(Debug, Default)]
pub struct HostState {
    pub state: State,
    pub authtok: Option<Secret>,
    pub oldauthtok: Option<Secret>,
    /// The code `pam_get_user` failed with, which it repeats until
    /// `PAM_USER` or `PAM_USER_PROMPT` is set (`former.fail_user`).
    pub fail_user: Option<u32>,
    /// To the host: what `getlogin()` gives in the application, for
    /// `pam_modutil_getlogin`. From the host: that name if a module asked
    /// for it, which is when Linux-PAM starts to keep it.
    pub login: Option<Vec<u8>>,
}

impl HostState {
    fn encode(&self, w: &mut Writer) -> Result<(), WireError> {
        self.state.check()?;
        self.state.encode(w);
        for t in [&self.authtok, &self.oldauthtok] {
            if let Some(s) = t {
                check_len(s.len(), MAX_BYTES)?;
            }
            w.opt(t.as_ref(), |w, s| w.bytes(s.expose()));
        }
        w.opt(self.fail_user.as_ref(), |w, c| w.u32(*c));
        if let Some(l) = &self.login {
            check_len(l.len(), MAX_BYTES)?;
        }
        w.opt(self.login.as_ref(), |w, l| w.bytes(l));
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<HostState, WireError> {
        Ok(HostState {
            state: State::decode(r)?,
            authtok: r.opt(|r| Ok(Secret::from_slice(r.bytes()?)))?,
            oldauthtok: r.opt(|r| Ok(Secret::from_slice(r.bytes()?)))?,
            fail_user: r.opt(|r| r.u32())?,
            login: r.opt(|r| Ok(r.bytes()?.to_vec()))?,
        })
    }
}

/// Variables of the application's own environment (not the PAM one) that
/// modules read with `getenv`:
///
/// - `DISPLAY`, `XAUTHORITY`, `XAUTHLOCALHOSTNAME`: pam_xauth, whose access
///   it hands on;
/// - `SSH_AUTH_SOCK`: pam_ssh_agent_auth and pam_rssh, the agent to ask
///   (sudo without a password);
/// - `SUDO_COMMAND`: pam_ssh_agent_auth and pam_duo, for their messages;
/// - `GNOME_KEYRING_CONTROL`, `XDG_RUNTIME_DIR`: pam_gnome_keyring;
/// - `PKCS11_LOGIN_TOKEN_NAME`: pam_sss, set by GDM.
///
/// A module in the helper sees these and nothing else of the application's
/// environment. **A variable that some module reads with `secure_getenv`
/// must not be added.** In a setuid program that function answers "not
/// set", because the variable comes from the user. The helper is no setuid
/// program, so there it would answer, and `XDG_CONFIG_HOME` would let any
/// user of sudo point pam_u2f at a key file of their own.
pub const HOST_ENV: [&str; 8] = [
    "DISPLAY",
    "XAUTHORITY",
    "XAUTHLOCALHOSTNAME",
    "SSH_AUTH_SOCK",
    "SUDO_COMMAND",
    "GNOME_KEYRING_CONTROL",
    "XDG_RUNTIME_DIR",
    "PKCS11_LOGIN_TOKEN_NAME",
];

/// Daemon to host.
#[derive(Debug)]
pub enum ToHost {
    /// Run one `pam_sm_*` function of the module at `path`.
    ///
    /// `ruid` and `rgid` are the real ids of the application. The host
    /// takes them as its own real ids for the call, because modules decide
    /// by `getuid()` who is asking: pam_unix lets real-uid 0 change a
    /// password without knowing the old one, pam_rootok lets it in.
    ///
    /// `env` holds those variables of the application's environment that
    /// modules look at with `getenv` (`HOST_ENV`), as `NAME=value`; the
    /// helper has no others of them.
    Invoke { path: Vec<u8>, op: Op, flags: u32, args: Vec<Vec<u8>>, ruid: u32, rgid: u32, env: Vec<Vec<u8>>, st: HostState },
    /// Answer to `FromHost::Conv`.
    ConvReply { rc: u32, replies: Vec<Option<Secret>> },
    /// The transaction ends (`pam_end`): run the modules' data cleanups.
    End { status: u32 },
    /// First message to a helper that a service manager started: the
    /// arguments the daemon would have started it with.
    Start { args: Vec<Vec<u8>> },
}

/// Host to daemon.
#[derive(Debug)]
pub enum FromHost {
    /// The module called the conversation function.
    Conv { msgs: Vec<ConvMsg> },
    /// The module logged something (`pam_syslog`); `prio` is a syslog level.
    Log { prio: u8, text: Vec<u8> },
    /// The call returned. `code` is the module's `int`, as bits. `delay` is
    /// the longest `pam_fail_delay` it asked for.
    Done { code: u32, st: HostState, delay: Option<u32> },
    /// Cleanups ran; the host exits.
    Ended,
    /// First message from a helper that a service manager started: its
    /// process id, so that the daemon can end it if a module hangs.
    Ready { pid: u32 },
}

/// The kinds of message, for the rules on who says what when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Start,
    Invoke,
    ConvReply,
    End,
    Ready,
    Conv,
    Log,
    Done,
    Ended,
}

impl Kind {
    pub const ALL: [Kind; 9] = [
        Kind::Start, Kind::Invoke, Kind::ConvReply, Kind::End, Kind::Ready, Kind::Conv, Kind::Log, Kind::Done, Kind::Ended,
    ];
}

/// How far the talk between daemon and helper is.
///
/// Each end keeps its own copy and moves it on with every message it sends
/// or receives. `lean/Oxipam/HostTalk.lean` has the same table and proves
/// that the two copies never disagree and that the two ends never wait for
/// each other; `tests/model/talk.py` compares the tables entry by entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// The service manager started the helper; it says `Ready`.
    Greeting,
    /// The daemon says `Start`.
    Briefing,
    /// No module is running. The daemon says `Invoke` or `End`.
    Idle,
    /// A module is running. The helper asks, logs, or is `Done`.
    Running,
    /// A module waits for the application's answer.
    Asking,
    /// Cleanups are running. The helper logs, or says `Ended`.
    Ending,
    /// Over, or broken off.
    Closed,
}

impl Phase {
    pub const ALL: [Phase; 7] = [
        Phase::Greeting, Phase::Briefing, Phase::Idle, Phase::Running, Phase::Asking, Phase::Ending, Phase::Closed,
    ];
}

impl Table for Phase {
    type Kind = Kind;
    const CLOSED: Phase = Phase::Closed;

    fn after(self, kind: Kind) -> Option<Phase> {
        Some(match (self, kind) {
            (Phase::Greeting, Kind::Ready) => Phase::Briefing,
            (Phase::Briefing, Kind::Start) => Phase::Idle,
            (Phase::Idle, Kind::Invoke) => Phase::Running,
            (Phase::Idle, Kind::End) => Phase::Ending,
            (Phase::Running, Kind::Conv) => Phase::Asking,
            (Phase::Running, Kind::Log) => Phase::Running,
            (Phase::Running, Kind::Done) => Phase::Idle,
            (Phase::Asking, Kind::ConvReply) => Phase::Running,
            (Phase::Ending, Kind::Log) => Phase::Ending,
            (Phase::Ending, Kind::Ended) => Phase::Closed,
            _ => return None,
        })
    }
}

/// One end of the connection between daemon and helper. Messages go through
/// it only when it is their turn.
pub type Channel = talk::Channel<Phase>;

impl Channel {
    /// To a helper that got its arguments when it was started.
    pub fn direct(stream: UnixStream) -> Channel {
        Channel::new(stream, Phase::Idle)
    }

    /// To a helper that introduces itself first.
    pub fn served(stream: UnixStream) -> Channel {
        Channel::new(stream, Phase::Greeting)
    }
}

fn finish(w: Writer) -> Result<Writer, WireError> {
    check_len(w.len(), MAX_FRAME)?;
    Ok(w)
}

impl Message for ToHost {
    type Table = Phase;

    fn kind(&self) -> Kind {
        match self {
            ToHost::Invoke { .. } => Kind::Invoke,
            ToHost::ConvReply { .. } => Kind::ConvReply,
            ToHost::End { .. } => Kind::End,
            ToHost::Start { .. } => Kind::Start,
        }
    }

    fn encode(&self) -> Result<Writer, WireError> {
        let mut w = Writer::new();
        match self {
            ToHost::Invoke { path, op, flags, args, ruid, rgid, env, st } => {
                check_len(path.len(), MAX_BYTES)?;
                check_len(args.len(), MAX_LIST)?;
                for a in args {
                    check_len(a.len(), MAX_BYTES)?;
                }
                w.u8(1);
                w.bytes(path);
                w.u8(*op as u8);
                w.u32(*flags);
                w.list(args, |w, a| w.bytes(a));
                w.u32(*ruid);
                w.u32(*rgid);
                check_len(env.len(), MAX_LIST)?;
                for e in env {
                    check_len(e.len(), MAX_BYTES)?;
                }
                w.list(env, |w, e| w.bytes(e));
                st.encode(&mut w)?;
            }
            ToHost::ConvReply { rc, replies } => {
                check_len(replies.len(), MAX_LIST)?;
                for r in replies.iter().flatten() {
                    check_len(r.len(), MAX_BYTES)?;
                }
                w.u8(2);
                w.u32(*rc);
                w.list(replies, |w, r| w.opt(r.as_ref(), |w, s| w.bytes(s.expose())));
            }
            ToHost::End { status } => {
                w.u8(3);
                w.u32(*status);
            }
            ToHost::Start { args } => {
                check_len(args.len(), MAX_LIST)?;
                for a in args {
                    check_len(a.len(), MAX_BYTES)?;
                }
                w.u8(4);
                w.list(args, |w, a| w.bytes(a));
            }
        }
        finish(w)
    }

    fn decode(payload: &[u8]) -> Result<ToHost, WireError> {
        let mut r = Reader::new(payload);
        let msg = match r.u8()? {
            1 => ToHost::Invoke {
                path: r.bytes()?.to_vec(),
                op: Op::from_u8(r.u8()?).ok_or(WireError::BadValue)?,
                flags: r.u32()?,
                args: r.list(|r| Ok(r.bytes()?.to_vec()))?,
                ruid: r.u32()?,
                rgid: r.u32()?,
                env: r.list(|r| Ok(r.bytes()?.to_vec()))?,
                st: HostState::decode(&mut r)?,
            },
            2 => ToHost::ConvReply {
                rc: r.u32()?,
                replies: r.list(|r| r.opt(|r| Ok(Secret::from_slice(r.bytes()?))))?,
            },
            3 => ToHost::End { status: r.u32()? },
            4 => ToHost::Start { args: r.list(|r| Ok(r.bytes()?.to_vec()))? },
            _ => return Err(WireError::BadTag),
        };
        r.finish()?;
        Ok(msg)
    }
}

impl Message for FromHost {
    type Table = Phase;

    fn kind(&self) -> Kind {
        match self {
            FromHost::Conv { .. } => Kind::Conv,
            FromHost::Log { .. } => Kind::Log,
            FromHost::Done { .. } => Kind::Done,
            FromHost::Ended => Kind::Ended,
            FromHost::Ready { .. } => Kind::Ready,
        }
    }

    fn encode(&self) -> Result<Writer, WireError> {
        let mut w = Writer::new();
        match self {
            FromHost::Conv { msgs } => {
                check_len(msgs.len(), MAX_LIST)?;
                for m in msgs {
                    check_len(m.text.len(), MAX_BYTES)?;
                }
                w.u8(1);
                w.list(msgs, |w, m| {
                    w.u32(m.style);
                    w.bytes(&m.text);
                });
            }
            FromHost::Log { prio, text } => {
                check_len(text.len(), MAX_BYTES)?;
                w.u8(2);
                w.u8(*prio);
                w.bytes(text);
            }
            FromHost::Done { code, st, delay } => {
                w.u8(3);
                w.u32(*code);
                st.encode(&mut w)?;
                w.opt(delay.as_ref(), |w, d| w.u32(*d));
            }
            FromHost::Ended => w.u8(4),
            FromHost::Ready { pid } => {
                w.u8(5);
                w.u32(*pid);
            }
        }
        finish(w)
    }

    fn decode(payload: &[u8]) -> Result<FromHost, WireError> {
        let mut r = Reader::new(payload);
        let msg = match r.u8()? {
            1 => FromHost::Conv { msgs: r.list(|r| Ok(ConvMsg { style: r.u32()?, text: r.bytes()?.to_vec() }))? },
            2 => FromHost::Log { prio: r.u8()?, text: r.bytes()?.to_vec() },
            3 => FromHost::Done { code: r.u32()?, st: HostState::decode(&mut r)?, delay: r.opt(|r| r.u32())? },
            4 => FromHost::Ended,
            5 => FromHost::Ready { pid: r.u32()? },
            _ => return Err(WireError::BadTag),
        };
        r.finish()?;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::write_frame;

    /// See `HOST_ENV`: what a setuid program hides from its modules must not
    /// reach them here.
    #[test]
    fn no_variable_that_secure_getenv_would_hide() {
        for name in ["XDG_CONFIG_HOME", "HOME", "PATH", "KRB5CCNAME", "KRB5_CONFIG", "LD_PRELOAD", "DBUS_SYSTEM_BUS_ADDRESS"] {
            assert!(!HOST_ENV.contains(&name), "{name}");
        }
    }

    #[test]
    fn invoke_round_trips_with_tokens() {
        let msg = ToHost::Invoke {
            path: b"/lib/security/pam_x.so".to_vec(),
            op: Op::Authenticate,
            flags: 0x8000,
            args: vec![b"try_first_pass".to_vec(), b"x=y".to_vec()],
            ruid: 1000,
            rgid: 100,
            env: vec![b"DISPLAY=:0".to_vec()],
            st: HostState {
                state: State { service: b"login".to_vec(), user: Some(b"u".to_vec()), ..State::default() },
                authtok: Some(Secret::from_slice(b"pw")),
                oldauthtok: None,
                fail_user: Some(19),
                login: Some(b"LOGIN".to_vec()),
            },
        };
        let bytes = msg.encode().unwrap();
        let ToHost::Invoke { path, op, flags, args, ruid, rgid, env, st } = ToHost::decode(bytes.as_slice()).unwrap() else {
            panic!()
        };
        assert_eq!((ruid, rgid), (1000, 100));
        assert_eq!(env, [b"DISPLAY=:0".to_vec()]);
        assert_eq!((path.as_slice(), op, flags, args.len()), (&b"/lib/security/pam_x.so"[..], Op::Authenticate, 0x8000, 2));
        assert_eq!(st.authtok.unwrap().expose(), b"pw");
        assert!(st.oldauthtok.is_none());
        assert_eq!(st.login.as_deref(), Some(&b"LOGIN"[..]));
        // Canonical: re-encoding gives the same bytes; a trailing byte is refused.
        let mut longer = bytes.as_slice().to_vec();
        longer.push(0);
        assert!(ToHost::decode(&longer).is_err());
    }

    #[test]
    fn out_of_turn_is_not_sent_and_ends_it_when_heard() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut daemon, mut helper) = (Channel::direct(a), Channel::direct(b));
        // Nobody asked: not sent, and the talk goes on.
        assert!(helper.send(&FromHost::Conv { msgs: Vec::new() }).is_err());
        daemon.send(&ToHost::End { status: 0 }).unwrap();
        assert!(matches!(helper.recv().unwrap(), ToHost::End { .. }));
        assert!(helper.send(&FromHost::Conv { msgs: Vec::new() }).is_err());
        helper.send(&FromHost::Log { prio: 6, text: b"x".to_vec() }).unwrap();
        helper.send(&FromHost::Ended).unwrap();
        assert!(matches!(daemon.recv().unwrap(), FromHost::Log { .. }));
        assert!(matches!(daemon.recv().unwrap(), FromHost::Ended));
        assert!(daemon.recv::<FromHost>().is_err());

        // A helper that keeps no rules.
        let (a, mut b) = UnixStream::pair().unwrap();
        let mut daemon = Channel::direct(a);
        for m in [FromHost::Ended, FromHost::Done { code: 0, st: HostState::default(), delay: None }] {
            write_frame(&mut b, m.encode().unwrap().as_slice()).unwrap();
        }
        assert!(daemon.recv::<FromHost>().is_err(), "nothing was asked of it");
        assert!(daemon.recv::<FromHost>().is_err(), "and what follows counts for nothing");
        assert!(daemon.send(&ToHost::End { status: 0 }).is_err());
    }

    #[test]
    fn start_and_ready_round_trip() {
        let bytes = ToHost::Start { args: vec![b"listed".to_vec(), b"write=/etc".to_vec()] }.encode().unwrap();
        let ToHost::Start { args } = ToHost::decode(bytes.as_slice()).unwrap() else { panic!() };
        assert_eq!(args, [b"listed".to_vec(), b"write=/etc".to_vec()]);
        let bytes = FromHost::Ready { pid: 77 }.encode().unwrap();
        assert!(matches!(FromHost::decode(bytes.as_slice()).unwrap(), FromHost::Ready { pid: 77 }));
    }

    #[test]
    fn done_round_trips() {
        let msg = FromHost::Done { code: (-3i32) as u32, st: HostState::default(), delay: Some(2_000_000) };
        let bytes = msg.encode().unwrap();
        let FromHost::Done { code, delay, .. } = FromHost::decode(bytes.as_slice()).unwrap() else { panic!() };
        assert_eq!((code as i32, delay), (-3, Some(2_000_000)));
    }
}
