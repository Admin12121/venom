#![allow(non_snake_case)]
#![allow(clippy::upper_case_acronyms)]

pub mod app;
pub mod cmd;
pub mod dll;
pub mod json;
pub mod net;
pub mod os;

pub use app::cli::{cli, cli_args};
