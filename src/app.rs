//! Application layer: CLI, run loop, command table, selftest.
pub mod check;
pub mod cli;
pub mod commands;
pub mod run;
pub mod selftest;
pub mod target;
pub mod util;

pub const VERSION: &str = "1.2.0";

pub struct Flags {
    pub now: bool,
    pub debug: bool,
    pub wait: bool,
}
