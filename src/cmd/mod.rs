//! Command surface: in-process builtins, own shell, process execution.

pub mod builtin;
pub mod crypto;
pub mod png;
pub mod process;
pub mod shell;

pub use builtin::user_name;
pub use crypto::{hmac_hex, sha256_hex, verify_hmac};
pub use png::{capture_screen_png, screenshot_file};
pub use process::{kill_running, run_process, run_process_io};
pub use shell::{parse_cmdline, run_cmd, run_shell};

#[derive(Default)]
pub struct Out {
    pub text: String,
    pub files: Vec<(String, Vec<u8>)>,
}

impl Out {
    pub fn t(s: impl Into<String>) -> Out {
        Out {
            text: s.into(),
            files: Vec::new(),
        }
    }
}

pub fn run(line: &str) -> Out {
    let line = line.strip_prefix('!').unwrap_or(line);
    let parts = shell::parse_cmdline(line);
    match parts.first().map(|s| s.as_str()) {
        None => Out::default(),
        Some("screenshot") => png::screenshot_file(),
        Some(c) => match builtin::builtin(c, &parts[1..]) {
            Some(o) => o,
            None => process::run_line(line),
        },
    }
}
