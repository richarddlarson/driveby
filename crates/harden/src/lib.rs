//! The start-up hardening every DriveBy sensor goes through before it reads the network
//! (spec 17 §3, D-027), in this order: read the configuration, bind, drop every capability,
//! set `no_new_privs` and resource limits, apply Landlock, apply seccomp, and only then start.
//! It also holds the few socket calls the sensors need that `rustix` doesn't wrap.
//!
//! This crate and `crates/capture` are the only places `unsafe` code may appear, each in a module
//! named `sys.rs` (spec 17 §3).

pub mod sys;
