//! Two programs that talk in turns over a socket.
//!
//! A [`Table`] says how far a talk is and which message may come next. Each
//! end keeps its own copy of the phase in a [`Channel`] and moves it on with
//! every message it sends or receives, so nothing out of turn is sent, and
//! nothing out of turn is taken.
//!
//! `lean/Oxipam/Talk.lean` proves for every table in which only one end may
//! speak at a time that the two copies never disagree and that the two ends
//! never wait for each other. There are two tables: [`crate::turns`]
//! (application and daemon) and [`crate::hostwire`] (daemon and the helper
//! for C modules). `tests/model/talk.py` compares both with the ones in
//! Lean, entry by entry.

use crate::wire::{Frame, WireError, Writer, read_frame, write_frame};
use std::io;
use std::os::unix::net::UnixStream;

/// The phases of a talk, and what may be said in each.
pub trait Table: Copy + Eq + std::fmt::Debug {
    /// The kinds of message, of both directions.
    type Kind: Copy + std::fmt::Debug;
    /// Over, or broken off. Nothing may be said in it.
    const CLOSED: Self;
    /// The phase after a message, or `None` if it is not its turn.
    fn after(self, kind: Self::Kind) -> Option<Self>;
}

/// A message of either direction.
pub trait Message: Sized {
    type Table: Table;
    fn kind(&self) -> <Self::Table as Table>::Kind;
    fn encode(&self) -> Result<Writer, WireError>;
    fn decode(payload: &[u8]) -> Result<Self, WireError>;
}

#[derive(Debug)]
pub enum TalkError {
    /// The connection broke, now or earlier.
    Io(io::Error),
    /// The message cannot be encoded, or what came is no message.
    Wire(WireError),
    /// It is not this end's turn to say that. Nothing was sent.
    NotOurTurn,
    /// The other end said something out of turn.
    NotTheirTurn,
}

impl From<TalkError> for io::Error {
    fn from(e: TalkError) -> io::Error {
        match e {
            TalkError::Io(e) => e,
            TalkError::Wire(e) => e.into(),
            TalkError::NotOurTurn => io::Error::new(io::ErrorKind::InvalidInput, "not our turn to say this"),
            TalkError::NotTheirTurn => io::Error::new(io::ErrorKind::InvalidData, "message out of turn"),
        }
    }
}

/// One end of a connection. Messages go through it only when it is their
/// turn.
#[derive(Debug)]
pub struct Channel<T> {
    stream: UnixStream,
    phase: T,
}

impl<T: Table> Channel<T> {
    pub fn new(stream: UnixStream, phase: T) -> Channel<T> {
        Channel { stream, phase }
    }

    /// For timeouts, credentials and the like, not for reading or writing.
    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }

    pub fn into_stream(self) -> UnixStream {
        self.stream
    }

    /// Say something. Out of turn, or if it cannot be encoded, it is not
    /// sent, and nothing changes: the other end never hears of it.
    pub fn send<M: Message<Table = T>>(&mut self, msg: &M) -> Result<(), TalkError> {
        if self.phase == T::CLOSED {
            return Err(TalkError::Io(io::ErrorKind::NotConnected.into()));
        }
        let next = self.phase.after(msg.kind()).ok_or(TalkError::NotOurTurn)?;
        let w = msg.encode().map_err(TalkError::Wire)?;
        self.phase = T::CLOSED;
        write_frame(&mut self.stream, w.as_slice()).map_err(TalkError::Io)?;
        self.phase = next;
        Ok(())
    }

    /// Hear something. If the other end breaks off, sends what is no message
    /// or speaks out of turn, that was the last of it.
    pub fn recv<M: Message<Table = T>>(&mut self) -> Result<M, TalkError> {
        self.recv_with(|stream| read_frame(stream))?.ok_or(TalkError::Io(io::ErrorKind::UnexpectedEof.into()))
    }

    /// The same with a reader of the caller's. `None`: the other end hung
    /// up before it began a message.
    pub fn recv_with<M: Message<Table = T>>(
        &mut self,
        read: impl FnOnce(&UnixStream) -> io::Result<Option<Frame>>,
    ) -> Result<Option<M>, TalkError> {
        if self.phase == T::CLOSED {
            return Err(TalkError::Io(io::ErrorKind::NotConnected.into()));
        }
        let phase = std::mem::replace(&mut self.phase, T::CLOSED);
        let Some(frame) = read(&self.stream).map_err(TalkError::Io)? else { return Ok(None) };
        let msg = M::decode(frame.payload()).map_err(TalkError::Wire)?;
        self.phase = phase.after(msg.kind()).ok_or(TalkError::NotTheirTurn)?;
        Ok(Some(msg))
    }
}
