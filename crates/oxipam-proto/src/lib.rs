//! Types shared by every oxipam component: PAM constants, validated names,
//! secrets, and the wire format between a client and the daemon.
#![forbid(unsafe_code)]

pub mod keyfile;
pub mod code;
pub mod consts;
pub mod delay;
pub mod env;
pub mod hostwire;
pub mod names;
pub mod secret;
pub mod talk;
pub mod turns;
pub mod wire;

pub use code::PamCode;
pub use consts::Op;
pub use names::{ServiceName, UserName};
pub use secret::Secret;
