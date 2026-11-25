//! Own shell: pipes, redirection, sequencing, %VAR%, cmd-style aliases.

use super::process::{oem_decode, run_process, run_process_io};
use super::{builtin, Out};

pub fn parse_cmdline(s: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut b = String::new();
    let mut started = false;
    let mut q = false;
    let mut qc = '\0';
    for c in s.chars() {
        if q {
            if c == qc {
                q = false;
            } else {
                b.push(c);
            }
        } else {
            match c {
                '"' | '\'' => {
                    q = true;
                    qc = c;
                    started = true;
                }
                ' ' | '\t' => {
                    if started {
                        v.push(b.clone());
                        b.clear();
                        started = false;
                    }
                }
                _ => {
                    b.push(c);
                    started = true;
                }
            }
        }
    }
    if started {
        v.push(b);
    }
    v
}
pub fn run_cmd(line: &str) -> Out {
    // /c is supplied below; tolerate a user who typed it anyway
    let line = line
        .strip_prefix("/c ")
        .or_else(|| line.strip_prefix("/C "))
        .unwrap_or(line);
    let mut v = vec!["cmd".to_string(), "/c".to_string()];
    v.push(line.to_string());
    let (code, so, se, to, trunc) = run_process(&v);
    let mut s = oem_decode(&so);
    if !se.is_empty() {
        s.push_str(&oem_decode(&se));
    }
    if trunc {
        s.push_str("\n[output truncated at 256 KiB]");
    }
    if to {
        s.push_str("\n[timeout: tree killed]");
    }
    if s.is_empty() {
        s = format!("[exit {code}]");
    }
    let mut o = Out::t(s).code();
    o.status = Some(code);
    if code == 127 {
        o = o
            .lvl(super::Level::Error)
            .hint("`!cmd <line>` runs cmd internals");
    } else if code != 0 {
        o = o.lvl(super::Level::Error);
    } else {
        o = o.lvl(super::Level::Success);
    }
    o
}

#[derive(PartialEq, Clone, Copy)]
enum Sep {
    Seq,
    And,
    Or,
    Pipe,
}

enum Redir {
    None,
    Out(String, bool), // path, append
    In(String),
}

fn split_ops(line: &str) -> Vec<(Sep, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    let mut qc = '\0';
    let mut it = line.chars().peekable();
    let mut sep = Sep::Seq;
    while let Some(c) = it.next() {
        if q {
            cur.push(c);
            if c == qc {
                q = false;
            }
            continue;
        }
        match c {
            '"' | '\'' => {
                q = true;
                qc = c;
                cur.push(c);
            }
            '|' => {
                let or = it.peek() == Some(&'|');
                if or {
                    it.next();
                }
                out.push((sep, cur.trim().to_string()));
                cur.clear();
                sep = if or { Sep::Or } else { Sep::Pipe };
            }
            '&' => {
                let and = it.peek() == Some(&'&');
                if and {
                    it.next();
                }
                out.push((sep, cur.trim().to_string()));
                cur.clear();
                sep = if and { Sep::And } else { Sep::Seq };
            }
            ';' => {
                out.push((sep, cur.trim().to_string()));
                cur.clear();
                sep = Sep::Seq;
            }
            _ => cur.push(c),
        }
    }
    out.push((sep, cur.trim().to_string()));
    out
}

fn expand_env(s: &str) -> String {
    let mut o = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            o.push(c);
            continue;
        }
        let mut name = String::new();
        let mut closed = false;
        while let Some(&n) = it.peek() {
            if n == '%' {
                it.next();
                closed = true;
                break;
            }
            if !(n.is_ascii_alphanumeric() || n == '_' || n == '(' || n == ')') {
                break;
            }
            name.push(n);
            it.next();
        }
        if closed && !name.is_empty() {
            o.push_str(&std::env::var(&name).unwrap_or_default());
        } else {
            o.push('%');
            o.push_str(&name);
        }
    }
    o
}

/// Strip `>`/`>>`/`<` (outside quotes) from one segment.
fn parse_redir(seg: &str) -> (String, Redir) {
    let mut q = false;
    let mut qc = '\0';
    let bytes: Vec<char> = seg.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if q {
            if c == qc {
                q = false;
            }
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            q = true;
            qc = c;
            i += 1;
            continue;
        }
        if c == '>' {
            let append = bytes.get(i + 1) == Some(&'>');
            let start = if append { i + 2 } else { i + 1 };
            let path: String = bytes[start..].iter().collect();
            let cmd: String = bytes[..i].iter().collect();
            let path = path.trim().trim_matches('"').trim().to_string();
            if path.is_empty() {
                return (cmd.trim().to_string(), Redir::None);
            }
            return (cmd.trim().to_string(), Redir::Out(path, append));
        }
        if c == '<' && i > 0 {
            let start = i + 1;
            let path: String = bytes[start..].iter().collect();
            let cmd: String = bytes[..i].iter().collect();
            let path = path.trim().trim_matches('"').trim().to_string();
            if path.is_empty() {
                return (cmd.trim().to_string(), Redir::None);
            }
            return (cmd.trim().to_string(), Redir::In(path));
        }
        i += 1;
    }
    (seg.trim().to_string(), Redir::None)
}

fn alias(cmd: &str) -> &str {
    match cmd.to_ascii_lowercase().as_str() {
        "dir" => "ls",
        "del" | "erase" => "rm",
        "type" => "cat",
        "copy" => "cp",
        "move" => "mv",
        "md" => "mkdir",
        "rd" => "rmdir",
        "set" => "env",
        // unix habit against Windows tools, and the reverse
        "ifconfig" => "ipconfig",
        "netstat" => "netstat",
        _ => cmd,
    }
}

struct Step {
    code: i32,
    data: Vec<u8>,
    err: String,
}

fn one_stage(seg: &str, input: Option<Vec<u8>>) -> Step {
    let parts = parse_cmdline(&expand_env(seg));
    let Some(raw) = parts.first().cloned() else {
        return Step {
            code: 0,
            data: Vec::new(),
            err: String::new(),
        };
    };
    // aliases rewrite the program itself, builtin or external (ifconfig)
    let first = alias(&raw).to_string();
    let args: Vec<String> = parts[1..].to_vec();
    if let Some(o) = builtin::builtin(&first, &args) {
        let mut err = String::new();
        if o.text.contains("usage:") {
            err.push_str(&o.text);
        }
        return Step {
            code: 0,
            data: o.text.into_bytes(),
            err,
        };
    }
    let mut argv = vec![first.clone()];
    argv.extend(args);
    let (code, so, se, to, _) = run_process_io(&argv, input);
    let mut err = String::from_utf8_lossy(&se).into_owned();
    if to {
        err.push_str("\n[timeout]");
    }
    Step {
        code,
        data: so,
        err,
    }
}

/// Own shell. `|`, `;`, `&&`, `||`, `>`, `>>`, `<`, `%VAR%`, cmd-style aliases.
pub fn run_shell(line: &str) -> Out {
    let segs = split_ops(line);
    let mut text = String::new();
    let mut last_code = 0i32;
    let mut i = 0usize;

    while i < segs.len() {
        let (sep, first) = &segs[i];
        match sep {
            Sep::And if last_code != 0 => {
                i += 1;
                continue;
            }
            Sep::Or if last_code == 0 => {
                i += 1;
                continue;
            }
            _ => {}
        }
        // gather the pipeline for this group
        let mut group: Vec<String> = vec![first.clone()];
        while i + 1 < segs.len() && segs[i + 1].0 == Sep::Pipe {
            i += 1;
            group.push(segs[i].1.clone());
        }
        i += 1;

        let mut input: Option<Vec<u8>> = None;
        let mut out_redir = Redir::None;
        let mut pipe_err = String::new();
        let mut ok = true;

        for (n, stage) in group.iter().enumerate() {
            let (cmd, redir) = parse_redir(stage);
            let last = n + 1 == group.len();
            if last {
                out_redir = redir;
            } else if let Redir::In(p) = &redir {
                match std::fs::read(p) {
                    Ok(b) => input = Some(b),
                    Err(e) => {
                        pipe_err.push_str(&format!("{e}\n"));
                        ok = false;
                        break;
                    }
                }
            }
            if cmd.is_empty() {
                ok = false;
                break;
            }
            let step = one_stage(&cmd, input.take());
            last_code = step.code;
            if !step.err.is_empty() {
                pipe_err.push_str(&step.err);
                if !pipe_err.ends_with('\n') {
                    pipe_err.push('\n');
                }
            }
            if last {
                match &out_redir {
                    Redir::Out(p, append) => {
                        let mut f = match std::fs::OpenOptions::new()
                            .create(true)
                            .write(true)
                            .append(*append)
                            .truncate(!*append)
                            .open(p)
                        {
                            Ok(f) => f,
                            Err(e) => {
                                pipe_err.push_str(&format!("{e}\n"));
                                ok = false;
                                break;
                            }
                        };
                        use std::io::Write;
                        if f.write_all(&step.data).is_err() {
                            ok = false;
                        }
                    }
                    _ => {
                        // keep chained commands from running together
                        if !text.is_empty() && !text.ends_with('\n') {
                            text.push('\n');
                        }
                        text.push_str(&String::from_utf8_lossy(&step.data));
                    }
                }
            } else {
                input = Some(step.data);
            }
            if step.code != 0 && step.code != 1 {
                // keep going through the pipeline unless the start failed
                if step.code == 127 {
                    break;
                }
            }
        }
        if !ok {
            last_code = last_code.max(1);
        }
        if !pipe_err.is_empty() {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&pipe_err);
        }
    }
    if text.trim().is_empty() {
        text = format!("[exit {last_code}]");
    }
    let mut o = Out::t(text).code();
    o.status = Some(last_code);
    if last_code == 127 {
        o = o
            .lvl(super::Level::Error)
            .hint("`!cmd <line>` runs cmd internals");
    } else if last_code != 0 {
        o = o.lvl(super::Level::Error);
    } else {
        o = o.lvl(super::Level::Success);
    }
    o
}
