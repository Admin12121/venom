//! Command surface: in-process builtins, own shell, process execution.

pub mod builtin;
pub mod crypto;
pub mod png;
pub mod process;
pub mod shell;

pub use builtin::user_name;
pub use crypto::{hmac_hex, hmac_hex_ver, sha256_hex, verify_hmac, verify_hmac_ver};
pub use png::{capture_screen_rgba, screenshot_file};
pub use process::{kill_running, run_process, run_process_io};
pub use shell::{parse_cmdline, run_cmd, run_shell};

#[derive(Clone, Copy, Default, PartialEq)]
pub enum Level {
    #[default]
    Info,
    Success,
    Error,
    Warning,
    Processing,
}

impl Level {
    pub fn word(self) -> &'static str {
        match self {
            Level::Info => "Info",
            Level::Success => "Success",
            Level::Error => "Error",
            Level::Warning => "Warning",
            Level::Processing => "Processing",
        }
    }
}

#[derive(Default)]
pub struct Out {
    pub level: Level,
    /// markdown body; fenced as text when `code`
    pub text: String,
    pub code: bool,
    /// hint line, rendered as a quote
    pub hint: String,
    /// execution tier that ran it (builtin/shell/cmd/psh/exec), shown in the
    /// footer so the operator can see where a line landed
    pub via: &'static str,
    /// nobody matched this one (e.g. !log for another id) — send nothing
    pub skip: bool,
    /// exit-code-only answer
    pub quiet: bool,
    /// last child exit status, for --quiet
    pub status: Option<i32>,
    /// ignore the 30-line tail
    pub full: bool,
    pub files: Vec<(String, Vec<u8>)>,
}

impl Out {
    pub fn t(s: impl Into<String>) -> Out {
        Out {
            text: s.into(),
            ..Default::default()
        }
    }

    pub fn lvl(mut self, l: Level) -> Out {
        self.level = l;
        self
    }

    pub fn code(mut self) -> Out {
        self.code = true;
        self
    }

    pub fn hint(mut self, h: impl Into<String>) -> Out {
        self.hint = h.into();
        self
    }
}

pub fn run(line: &str) -> Out {
    let line = line.strip_prefix('!').unwrap_or(line);
    let parts = shell::parse_cmdline(line);
    match parts.first().map(|s| s.as_str()) {
        None => Out::default(),
        Some("screenshot") => png::screenshot_file(false),
        Some(c) => match builtin::builtin(c, &parts[1..]) {
            Some(o) => o,
            None => process::run_line(line),
        },
    }
}
