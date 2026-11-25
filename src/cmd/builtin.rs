//! In-process builtins: no child process, no command line telemetry.

use windows::core::PWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::WindowsProgramming::GetUserNameW;

use super::Out;

use super::process::oem_decode;

pub fn builtin(cmd: &str, a: &[String]) -> Option<Out> {
    use std::{env, fs};
    match cmd {
        "pwd" => Some(Out::t(
            env::current_dir()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        )),
        "cd" => {
            let t = a.first().map(|s| s.as_str()).unwrap_or(".");
            Some(match env::set_current_dir(t) {
                Ok(_) => Out::default(),
                Err(x) => Out::t(format!("{x}")),
            })
        }
        "ls" => {
            // "/s", "-R" recurse; remaining args are paths
            let recurse = a
                .iter()
                .any(|x| x.eq_ignore_ascii_case("/s") || x == "-R" || x == "-r");
            let paths: Vec<String> = a
                .iter()
                .filter(|x| !x.starts_with('/') && !x.starts_with('-'))
                .cloned()
                .collect();
            let roots: Vec<String> = if paths.is_empty() {
                vec![".".into()]
            } else {
                paths
            };
            let mut v = Vec::new();
            let mut stack: Vec<(String, String)> =
                roots.into_iter().map(|r| (r.clone(), r)).collect();
            let mut seen = 0usize;
            while let Some((dir, label)) = stack.pop() {
                let it = match fs::read_dir(&dir) {
                    Ok(it) => it,
                    Err(_) if v.is_empty() => {
                        return Some(Out::t("ls: cannot open directory"));
                    }
                    Err(_) => continue,
                };
                let mut here = Vec::new();
                for e in it.flatten() {
                    seen += 1;
                    let Some(n) = e.file_name().to_str().map(|s| s.to_string()) else {
                        continue;
                    };
                    let md = e.metadata();
                    let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                    let sz = md.as_ref().map(|m| m.len()).unwrap_or(0);
                    if recurse {
                        here.push(format!(
                            "{}\\{}{}",
                            label.trim_end_matches('\\'),
                            n,
                            if is_dir { "/" } else { "" }
                        ));
                        if is_dir {
                            stack.push((format!("{dir}\\{n}"), format!("{label}\\{n}")));
                        }
                    } else {
                        here.push(format!("{n}{}\t{sz}", if is_dir { "/" } else { "" }));
                    }
                    if seen > 20_000 {
                        break;
                    }
                }
                here.sort();
                v.extend(here);
            }
            v.sort();
            Some(Out::t(v.join("\n")))
        }
        "cat" | "type" => Some(match a.first() {
            Some(p) => match fs::read(p) {
                Ok(b) => Out::t(oem_decode(&b)),
                Err(x) => Out::t(format!("{x}")),
            },
            None => Out::t(format!("usage: {cmd} <file>")),
        }),
        "mkdir" => Some(match a.first() {
            Some(p) => match fs::create_dir_all(p) {
                Ok(_) => Out::default(),
                Err(x) => Out::t(format!("{x}")),
            },
            None => Out::t("usage: mkdir <dir>"),
        }),
        "rmdir" => Some(match a.first() {
            Some(p) => match fs::remove_dir_all(p) {
                Ok(_) => Out::default(),
                Err(x) => Out::t(format!("{x}")),
            },
            None => Out::t("usage: rmdir <dir>"),
        }),
        "rm" => Some(match a.first() {
            Some(p) => match fs::remove_file(p) {
                Ok(_) => Out::default(),
                Err(x) => Out::t(format!("{x}")),
            },
            None => Out::t("usage: rm <file>"),
        }),
        "mv" => Some(if a.len() == 2 {
            match fs::rename(&a[0], &a[1]) {
                Ok(_) => Out::default(),
                Err(x) => Out::t(format!("{x}")),
            }
        } else {
            Out::t("usage: mv <src> <dst>")
        }),
        "cp" => Some(if a.len() == 2 {
            match fs::copy(&a[0], &a[1]) {
                Ok(_) => Out::default(),
                Err(x) => Out::t(format!("{x}")),
            }
        } else {
            Out::t("usage: cp <src> <dst>")
        }),
        "echo" => Some(Out::t(a.join(" "))),
        "find" => Some({
            let mut v = Vec::new();
            if let Some(pat) = a.first() {
                if let Ok(it) = fs::read_dir(".") {
                    for e in it.flatten() {
                        if let Some(n) = e.file_name().to_str() {
                            let m = match pat.find('*') {
                                Some(i) => {
                                    let (pre, suf0) = pat.split_at(i);
                                    n.starts_with(pre) && n.ends_with(&suf0[1..])
                                }
                                None => n == pat,
                            };
                            if m {
                                v.push(n.to_string());
                            }
                        }
                    }
                }
            }
            v.sort();
            Out::t(v.join("\n"))
        }),
        "whoami" => Some(Out::t(user_name())),
        "hostname" => Some(Out::t(
            std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into()),
        )),
        "env" => Some(match a.first() {
            Some(k) => Out::t(std::env::var(k).unwrap_or_default()),
            None => {
                let mut v: Vec<String> = std::env::vars()
                    .map(|(k, val)| format!("{k}={val}"))
                    .collect();
                v.sort();
                Out::t(v.join("\n"))
            }
        }),
        "drives" => Some(Out::t(drives())),
        "ps" => Some(Out::t(ps())),
        "date" => Some(Out::t(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| format!("unix {}", d.as_secs()))
                .unwrap_or_default(),
        )),
        _ => None,
    }
}

pub fn user_name() -> String {
    let mut buf = [0u16; 256];
    let mut n = buf.len() as u32;
    unsafe {
        if GetUserNameW(PWSTR(buf.as_mut_ptr()), &mut n).is_ok() {
            return String::from_utf16_lossy(&buf[..n.saturating_sub(1) as usize]);
        }
    }
    std::env::var("USERNAME").unwrap_or_else(|_| "unknown".into())
}

fn drives() -> String {
    let mask = unsafe { GetLogicalDrives() };
    let mut v = Vec::new();
    for i in 0..26 {
        if mask & (1 << i) != 0 {
            let letter = (b'A' + i as u8) as char;
            let root = format!("{letter}:\\");
            let w = crate::net::http::wide(&root);
            let t = unsafe { GetDriveTypeW(windows::core::PCWSTR(w.as_ptr())) };
            let kind = match t {
                2 => "removable",
                3 => "fixed",
                4 => "remote",
                5 => "cdrom",
                6 => "ramdisk",
                _ => "unknown",
            };
            v.push(format!("{root}\t{kind}"));
        }
    }
    v.join("\n")
}

fn ps() -> String {
    let mut v = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return "ps: snapshot failed".into();
        };
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                let name = String::from_utf16_lossy(
                    &pe.szExeFile[..pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(0)],
                );
                v.push(format!(
                    "{}\t{}\t{}",
                    pe.th32ProcessID, pe.th32ParentProcessID, name
                ));
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    v.join("\n")
}
