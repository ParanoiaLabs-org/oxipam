//! The oxipam engine.
//!
//! - [`config`]: reads `/etc/pam.d` the way Linux-PAM does.
//! - [`eval`]: the stack evaluator, a pure function.
//! - [`tx`], [`typestate`]: the transaction and the legal order of calls.
//! - [`model`]: the text form of an evaluator run, shared with the Lean model.
//! - [`module`]: what a module is; [`modules`]: the native ones;
//!   [`hosted`]: C modules run by a helper process.
//! - [`json`], [`varlink`]: just enough of both to talk to systemd-logind.
//!
//! No `unsafe` anywhere in this crate.
#![forbid(unsafe_code)]

pub mod action;
pub mod config;
pub mod crypt;
pub mod eval;
pub mod host;
pub mod hosted;
pub mod json;
pub mod lines;
pub mod log;
pub mod login;
pub mod model;
pub mod module;
pub mod modules;
pub mod pwfile;
pub mod sandbox;
pub mod tx;
pub mod typestate;
pub mod userdb;
pub mod varlink;

pub use oxipam_proto as proto;
