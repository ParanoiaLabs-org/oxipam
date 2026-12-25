//! Who says what when between an application (its `libpam.so.0`) and the
//! daemon. The messages are those of [`crate::wire`].
//!
//! `lean/Oxipam/CallTalk.lean` has the same table, with proofs about it;
//! see [`crate::talk`].

use crate::talk::{self, Table};
use crate::wire::{Reply, Request, WireError, Writer};

/// The kinds of message: first what the application says, then what the
/// daemon says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Hello,
    Start,
    Attach,
    Call,
    ConvReply,
    Applied,
    End,
    HelloOk,
    Started,
    Attached,
    Conv,
    Apply,
    Log,
    Result,
    Ended,
    Error,
}

impl Kind {
    pub const ALL: [Kind; 16] = [
        Kind::Hello, Kind::Start, Kind::Attach, Kind::Call, Kind::ConvReply, Kind::Applied, Kind::End,
        Kind::HelloOk, Kind::Started, Kind::Attached, Kind::Conv, Kind::Apply, Kind::Log, Kind::Result, Kind::Ended,
        Kind::Error,
    ];
}

/// How far the talk is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Just connected. The application says `Hello`.
    Fresh,
    /// The daemon says `HelloOk`, or refuses, and that is the end.
    Greeting,
    /// Nothing is going on. The application asks for something. Whether
    /// there is a transaction to ask it of is for the daemon to say: after
    /// a fork several processes may share the connection, and one of them
    /// may have ended it.
    Idle,
    /// The daemon begins a transaction; modules' complaints about the
    /// configuration come as `Log`.
    Starting,
    /// The daemon looks for the transaction to join.
    Attaching,
    /// A stack runs. The daemon asks, has the process changed, logs, or
    /// has the result.
    Calling,
    /// A module waits for the user's answer.
    Asking,
    /// A module waits for the process to be changed.
    Applying,
    /// The modules' cleanups run.
    Ending,
    /// Over, or broken off.
    Closed,
}

impl Phase {
    pub const ALL: [Phase; 10] = [
        Phase::Fresh, Phase::Greeting, Phase::Idle, Phase::Starting, Phase::Attaching, Phase::Calling, Phase::Asking,
        Phase::Applying, Phase::Ending, Phase::Closed,
    ];
}

impl Table for Phase {
    type Kind = Kind;
    const CLOSED: Phase = Phase::Closed;

    fn after(self, kind: Kind) -> Option<Phase> {
        Some(match (self, kind) {
            (Phase::Fresh, Kind::Hello) => Phase::Greeting,
            (Phase::Greeting, Kind::HelloOk) => Phase::Idle,
            (Phase::Greeting, Kind::Error) => Phase::Closed,
            (Phase::Idle, Kind::Start) => Phase::Starting,
            (Phase::Idle, Kind::Attach) => Phase::Attaching,
            (Phase::Idle, Kind::Call) => Phase::Calling,
            (Phase::Idle, Kind::End) => Phase::Ending,
            (Phase::Starting, Kind::Log) => Phase::Starting,
            (Phase::Starting, Kind::Started | Kind::Error) => Phase::Idle,
            (Phase::Attaching, Kind::Attached | Kind::Error) => Phase::Idle,
            (Phase::Calling, Kind::Conv) => Phase::Asking,
            (Phase::Calling, Kind::Apply) => Phase::Applying,
            (Phase::Calling, Kind::Log) => Phase::Calling,
            (Phase::Calling, Kind::Result | Kind::Error) => Phase::Idle,
            (Phase::Asking, Kind::ConvReply) => Phase::Calling,
            (Phase::Applying, Kind::Applied) => Phase::Calling,
            (Phase::Ending, Kind::Log) => Phase::Ending,
            (Phase::Ending, Kind::Ended) => Phase::Idle,
            _ => return None,
        })
    }
}

/// One end of the connection between application and daemon.
pub type Channel = talk::Channel<Phase>;

impl talk::Message for Request {
    type Table = Phase;

    fn kind(&self) -> Kind {
        match self {
            Request::Hello { .. } => Kind::Hello,
            Request::Start { .. } => Kind::Start,
            Request::Attach { .. } => Kind::Attach,
            Request::Call { .. } => Kind::Call,
            Request::ConvReply { .. } => Kind::ConvReply,
            Request::End { .. } => Kind::End,
            Request::Applied { .. } => Kind::Applied,
        }
    }

    fn encode(&self) -> Result<Writer, WireError> {
        Request::encode(self)
    }

    fn decode(payload: &[u8]) -> Result<Request, WireError> {
        Request::decode(payload)
    }
}

impl talk::Message for Reply {
    type Table = Phase;

    fn kind(&self) -> Kind {
        match self {
            Reply::HelloOk { .. } => Kind::HelloOk,
            Reply::Started { .. } => Kind::Started,
            Reply::Attached { .. } => Kind::Attached,
            Reply::Conv { .. } => Kind::Conv,
            Reply::Result { .. } => Kind::Result,
            Reply::Ended => Kind::Ended,
            Reply::Error { .. } => Kind::Error,
            Reply::Apply { .. } => Kind::Apply,
            Reply::Log { .. } => Kind::Log,
        }
    }

    fn encode(&self) -> Result<Writer, WireError> {
        Reply::encode(self)
    }

    fn decode(payload: &[u8]) -> Result<Reply, WireError> {
        Reply::decode(payload)
    }
}
