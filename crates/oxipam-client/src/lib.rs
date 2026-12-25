//! Talk to the oxipam daemon from Rust.
//!
//! - [`conn`]: the transport; what the libpam shim is built on.
//! - [`typed`]: a typestate API for new programs.
//! - [`logind`]: releasing the caller's own logind session.
#![forbid(unsafe_code)]

pub mod audit;
pub mod conn;
pub mod logind;
pub mod typed;

pub use conn::{CallResult, Connection, Converse, Error, Trust, socket_override, socket_path};
pub use oxipam_proto as proto;
