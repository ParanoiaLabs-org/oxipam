//! Wire-format cases for comparison with the Lean model.
//!
//! `wirecase gen N SEED` prints N random valid messages, one per line, as
//! `Q hex` (request), `R hex` (reply), `D hex` (daemon to helper) or
//! `H hex` (helper to daemon).
//!
//! `wirecase talk` prints the tables of who says what when between daemon and
//! helper and between application and daemon, as `oxipam-model talk` does.
//!
//! `wirecase` reads such lines (valid or not) and prints, for each, `ok hex`
//! with the message decoded and encoded again, or `err`. The Lean model's
//! `oxipam-model wire` must print the same.

use oxipam_proto::consts::Op;
use oxipam_proto::hostwire::{self, FromHost, HostState, ToHost};
use oxipam_proto::secret::Secret;
use oxipam_proto::talk::{Message, Table};
use oxipam_proto::turns;
use oxipam_proto::wire::{ConvMsg, Effect, Reply, Request, State, TOKEN_LEN};
use std::io::{self, BufRead, Write};

/// The table of who says what when, one line per entry.
fn table<T: Table>(out: &mut impl Write, phases: &[T], kinds: &[T::Kind]) -> io::Result<()> {
    for phase in phases {
        for kind in kinds {
            match phase.after(*kind) {
                Some(next) => writeln!(out, "{phase:?} {kind:?} -> {next:?}")?,
                None => writeln!(out, "{phase:?} {kind:?} -> refused")?,
            }
        }
    }
    Ok(())
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn u32(&mut self) -> u32 {
        match self.below(4) {
            0 => self.below(8) as u32,
            1 => u32::MAX - self.below(3) as u32,
            _ => self.next() as u32,
        }
    }
    fn u64(&mut self) -> u64 {
        match self.below(4) {
            0 => self.below(8),
            1 => u64::MAX - self.below(3),
            _ => self.next(),
        }
    }
    fn bytes(&mut self) -> Vec<u8> {
        let n = match self.below(20) {
            0 => 0,
            1 => 65536,
            2 => 300 + self.below(2000),
            _ => self.below(24),
        };
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn opt<T>(&mut self, f: impl FnOnce(&mut Rng) -> T) -> Option<T> {
        if self.below(2) == 0 { None } else { Some(f(self)) }
    }
    fn list<T>(&mut self, mut f: impl FnMut(&mut Rng) -> T) -> Vec<T> {
        let n = match self.below(12) {
            0 => 0,
            1 => 40 + self.below(40),
            _ => self.below(5),
        };
        (0..n).map(|_| f(self)).collect()
    }
    fn token(&mut self) -> [u8; TOKEN_LEN] {
        let mut t = [0u8; TOKEN_LEN];
        for b in &mut t {
            *b = self.next() as u8;
        }
        t
    }
    fn state(&mut self) -> State {
        State {
            service: self.bytes(),
            user: self.opt(Rng::bytes),
            tty: self.opt(Rng::bytes),
            rhost: self.opt(Rng::bytes),
            ruser: self.opt(Rng::bytes),
            user_prompt: self.opt(Rng::bytes),
            xdisplay: self.opt(Rng::bytes),
            authtok_type: self.opt(Rng::bytes),
            xauth: self.opt(|r| (r.bytes(), r.bytes())),
            env: self.list(Rng::bytes),
        }
    }
    fn effect(&mut self) -> Effect {
        match self.below(12) {
            11 => Effect::RequireAuditd,
            10 => Effect::RevokeSessionKeyring { flags: self.u32() },
            9 => Effect::ReleaseLogindSession { id: self.bytes() },
            8 => Effect::SetAmbientCaps { mask: self.u64() },
            7 => Effect::NoNewPrivs,
            0 => Effect::SetRlimit { resource: self.u32(), soft: self.u64(), hard: self.u64() },
            1 => Effect::SetPriority { nice: self.u32() },
            2 => Effect::SetUmask { mode: self.u32() },
            3 => Effect::SetLoginUid { uid: self.u32() },
            4 => Effect::SetGroups { gids: self.list(Rng::u32) },
            5 => Effect::JoinSessionKeyring { uid: self.u32(), gid: self.u32(), flags: self.u32() },
            _ => Effect::HoldFd { index: self.u32() },
        }
    }
    fn request(&mut self) -> Request {
        match self.below(7) {
            6 => Request::Applied { results: self.list(Rng::u32) },
            0 => Request::Hello { version: self.u32(), ruid: self.u32(), rgid: self.u32() },
            1 => Request::Start { service: self.bytes(), user: self.opt(Rng::bytes), confdir: self.opt(Rng::bytes) },
            2 => Request::Attach { token: self.token() },
            3 => Request::Call {
                op: Op::from_u8(1 + self.below(6) as u8).unwrap_or(Op::Authenticate),
                flags: self.u32(),
                state: self.state(),
            },
            4 => Request::ConvReply {
                rc: self.u32(),
                replies: self.list(|r| r.opt(|r| Secret::new(r.bytes()))),
            },
            _ => Request::End { status: self.u32() },
        }
    }
    fn reply(&mut self) -> Reply {
        match self.below(9) {
            8 => Reply::Log { prio: self.below(8) as u8, text: self.bytes() },
            7 => Reply::Apply { effects: self.list(Rng::effect) },
            0 => Reply::HelloOk { version: self.u32() },
            1 => Reply::Started { token: self.token(), state: self.state() },
            2 => Reply::Attached { state: self.state() },
            3 => Reply::Conv { msgs: self.list(|r| ConvMsg { style: r.u32(), text: r.bytes() }) },
            4 => Reply::Result {
                code: self.u32(),
                state: self.state(),
                delay: self.opt(Rng::u32),
                grantors: self.bytes(),
            },
            5 => Reply::Ended,
            _ => Reply::Error { code: self.u32(), text: self.bytes() },
        }
    }
}

impl Rng {
    fn host_state(&mut self) -> HostState {
        HostState {
            state: self.state(),
            authtok: self.opt(|r| Secret::new(r.bytes())),
            oldauthtok: self.opt(|r| Secret::new(r.bytes())),
            fail_user: self.opt(Rng::u32),
            login: self.opt(Rng::bytes),
        }
    }
    fn to_host(&mut self) -> ToHost {
        match self.below(5) {
            0 | 1 => ToHost::Invoke {
                path: self.bytes(),
                op: Op::from_u8(1 + self.below(6) as u8).unwrap_or(Op::Authenticate),
                flags: self.u32(),
                args: self.list(Rng::bytes),
                ruid: self.u32(),
                rgid: self.u32(),
                env: self.list(Rng::bytes),
                st: self.host_state(),
            },
            2 => ToHost::ConvReply { rc: self.u32(), replies: self.list(|r| r.opt(|r| Secret::new(r.bytes()))) },
            3 => ToHost::End { status: self.u32() },
            _ => ToHost::Start { args: self.list(Rng::bytes) },
        }
    }
    fn from_host(&mut self) -> FromHost {
        match self.below(5) {
            0 => FromHost::Conv { msgs: self.list(|r| ConvMsg { style: r.u32(), text: r.bytes() }) },
            1 => FromHost::Log { prio: self.next() as u8, text: self.bytes() },
            2 => FromHost::Done { code: self.u32(), st: self.host_state(), delay: self.opt(Rng::u32) },
            3 => FromHost::Ended,
            _ => FromHost::Ready { pid: self.u32() },
        }
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn check(line: &str) -> String {
    let Some((kind, h)) = line.trim().split_once(' ').or(Some((line.trim(), ""))) else { return "err".into() };
    let Some(payload) = unhex(h.trim()) else { return "err".into() };
    let again = match kind {
        "Q" => Request::decode(&payload).ok().and_then(|m| m.encode().ok()).map(|w| hex(w.as_slice())),
        "R" => Reply::decode(&payload).ok().and_then(|m| m.encode().ok()).map(|w| hex(w.as_slice())),
        "D" => ToHost::decode(&payload).ok().and_then(|m| m.encode().ok()).map(|w| hex(w.as_slice())),
        "H" => FromHost::decode(&payload).ok().and_then(|m| m.encode().ok()).map(|w| hex(w.as_slice())),
        _ => None,
    };
    again.map_or("err".into(), |h| format!("ok {h}"))
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut out = io::BufWriter::new(io::stdout().lock());
    if args.get(1).map(String::as_str) == Some("gen") {
        let n: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(100);
        let mut rng = Rng(args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1));
        for _ in 0..n {
            let (kind, w) = match rng.below(4) {
                0 => ("Q", rng.request().encode()),
                1 => ("R", rng.reply().encode()),
                2 => ("D", rng.to_host().encode()),
                _ => ("H", rng.from_host().encode()),
            };
            let line = w.ok().map(|w| format!("{kind} {}", hex(w.as_slice())));
            if let Some(line) = line {
                writeln!(out, "{line}")?;
            }
        }
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("talk") {
        table(&mut out, &hostwire::Phase::ALL, &hostwire::Kind::ALL)?;
        table(&mut out, &turns::Phase::ALL, &turns::Kind::ALL)?;
        return Ok(());
    }
    for line in io::stdin().lock().lines() {
        let line = line?;
        if !line.trim().is_empty() {
            writeln!(out, "{}", check(&line))?;
        }
    }
    Ok(())
}
