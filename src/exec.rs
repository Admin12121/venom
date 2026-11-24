// Command surface: file builtins in-process, everything else through a job object
// with a hard timeout, output cap and child-tree kill.
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Globalization::{MultiByteToWideChar, WideCharToMultiByte, CP_OEMCP, CP_UTF8};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, SetInformationJobObject, TerminateJobObject,
    JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};
use windows::Win32::System::WindowsProgramming::GetUserNameW;
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CAP: usize = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Default)]
pub struct Out {
    pub text: String,
    pub files: Vec<(String, Vec<u8>)>,
}

impl Out {
    fn t(s: impl Into<String>) -> Out {
        Out {
            text: s.into(),
            files: Vec::new(),
        }
    }
}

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

fn oem_decode(b: &[u8]) -> String {
    if b.is_empty() {
        return String::new();
    }
    unsafe {
        let n = MultiByteToWideChar(CP_OEMCP, Default::default(), b, None);
        if n <= 0 {
            return String::from_utf8_lossy(b).into_owned();
        }
        let mut w = vec![0u16; n as usize];
        if MultiByteToWideChar(CP_OEMCP, Default::default(), b, Some(&mut w)) <= 0 {
            return String::from_utf8_lossy(b).into_owned();
        }
        let m = WideCharToMultiByte(CP_UTF8, Default::default(), &w, None, None, None);
        if m <= 0 {
            return String::from_utf16_lossy(&w);
        }
        let mut u = vec![0u8; m as usize];
        if WideCharToMultiByte(CP_UTF8, Default::default(), &w, Some(&mut u), None, None) <= 0 {
            return String::from_utf16_lossy(&w);
        }
        String::from_utf8_lossy(&u).into_owned()
    }
}

struct Job(HANDLE);
impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn make_job() -> Option<Job> {
    unsafe {
        let h = CreateJobObjectW(None, None).ok()?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        info.ProcessMemoryLimit = 512 * 1024 * 1024;
        SetInformationJobObject(
            h,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .ok()?;
        Some(Job(h))
    }
}

fn pump<R: Read + Send + 'static>(mut r: R) -> (Arc<Mutex<(Vec<u8>, bool)>>, std::thread::JoinHandle<()>) {
    let buf = Arc::new(Mutex::new((Vec::new(), false)));
    let b2 = buf.clone();
    let h = std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match r.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut g = b2.lock().unwrap();
                    if g.0.len() < CAP {
                        g.0.extend_from_slice(&chunk[..n]);
                    } else {
                        g.1 = true;
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    (buf, h)
}

/// Run argv, return (exit code, stdout, stderr, timed_out).
pub fn run_process(argv: &[String]) -> (i32, Vec<u8>, Vec<u8>, bool) {
    if argv.is_empty() {
        return (0, Vec::new(), Vec::new(), false);
    }
    let mut cmd = Command::new(&argv[0]);
    for a in &argv[1..] {
        cmd.arg(a);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (127, Vec::new(), format!("{e}").into_bytes(), false),
    };

    let job = make_job();
    if let Some(j) = &job {
        unsafe {
            if let Ok(p) = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, child.id()) {
                let _ = AssignProcessToJobObject(j.0, p);
                let _ = CloseHandle(p);
            }
        }
    }

    let (out, jo) = pump(child.stdout.take().unwrap());
    let (err, je) = pump(child.stderr.take().unwrap());
    let start = Instant::now();
    let mut timed_out = false;
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(1),
            Ok(None) => {
                if start.elapsed() > TIMEOUT {
                    timed_out = true;
                    if let Some(j) = &job {
                        unsafe {
                            let _ = TerminateJobObject(j.0, 1);
                        }
                    } else {
                        let _ = child.kill();
                    }
                    let _ = child.wait();
                    break 124;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break 1;
            }
        }
    };
    // job drop closes the handle -> KILL_ON_JOB_CLOSE reaps grandchildren
    drop(job);
    let _ = jo.join();
    let _ = je.join();
    let so = out.lock().unwrap().clone();
    let se = err.lock().unwrap().clone();
    (code, so.0, se.0, timed_out)
}

fn run_line(line: &str) -> Out {
    let parts = parse_cmdline(line);
    if parts.is_empty() {
        return Out::default();
    }
    let (code, so, se, to) = run_process(&parts);
    let mut s = oem_decode(&so);
    if !se.is_empty() {
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str(&oem_decode(&se));
    }
    if to {
        s.push_str("\n[timeout: tree killed]");
    }
    if s.is_empty() {
        s = format!("[exit {code}]");
    }
    Out::t(s)
}

pub fn run_shell(line: &str) -> Out {
    let mut v = vec!["cmd".to_string(), "/c".to_string()];
    v.push(line.to_string());
    let (code, so, se, to) = run_process(&v);
    let mut s = oem_decode(&so);
    if !se.is_empty() {
        s.push_str(&oem_decode(&se));
    }
    if to {
        s.push_str("\n[timeout: tree killed]");
    }
    if s.is_empty() {
        s = format!("[exit {code}]");
    }
    Out::t(s)
}

fn builtin(cmd: &str, a: &[String]) -> Option<Out> {
    use std::{env, fs};
    match cmd {
        "pwd" => Some(Out::t(
            env::current_dir().map(|p| p.display().to_string()).unwrap_or_default(),
        )),
        "cd" => {
            let t = a.first().map(|s| s.as_str()).unwrap_or(".");
            Some(match env::set_current_dir(t) {
                Ok(_) => Out::default(),
                Err(x) => Out::t(format!("{x}")),
            })
        }
        "ls" => {
            let mut v = Vec::new();
            if let Ok(it) = fs::read_dir(a.first().map(|s| s.as_str()).unwrap_or(".")) {
                for e in it.flatten() {
                    if let Some(n) = e.file_name().to_str() {
                        let md = e.metadata();
                        let kind = md.as_ref().map(|m| if m.is_dir() { "/" } else { "" }).unwrap_or("");
                        let sz = md.as_ref().map(|m| m.len()).unwrap_or(0);
                        v.push(format!("{n}{kind}\t{sz}"));
                    }
                }
                v.sort();
                Some(Out::t(v.join("\n")))
            } else {
                Some(Out::t("ls: cannot open directory"))
            }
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
                let mut v: Vec<String> = std::env::vars().map(|(k, val)| format!("{k}={val}")).collect();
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
            let w = crate::winhttp::wide(&root);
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
                v.push(format!("{}\t{}\t{}", pe.th32ProcessID, pe.th32ParentProcessID, name));
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    v.join("\n")
}

pub fn run(line: &str) -> Out {
    let line = line.strip_prefix('!').unwrap_or(line);
    let parts = parse_cmdline(line);
    match parts.first().map(|s| s.as_str()) {
        None => Out::default(),
        Some("screenshot") => screenshot_file(),
        Some("cam") => cam_file(),
        Some(cmd) => match builtin(cmd, &parts[1..]) {
            Some(o) => o,
            None => run_line(line),
        },
    }
}

fn temp_png(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir();
    let n: u32 = unsafe { windows::Win32::System::Threading::GetCurrentProcessId() };
    dir.join(format!("{tag}-{n}.png"))
}

pub fn screenshot_file() -> Out {
    let p = temp_png("s");
    if !capture_screen_png(&p) {
        return Out::t("screenshot failed");
    }
    let b = std::fs::read(&p).unwrap_or_default();
    let _ = std::fs::remove_file(&p);
    if b.is_empty() {
        return Out::t("screenshot failed");
    }
    Out {
        text: String::new(),
        files: vec![("screen.png".into(), b)],
    }
}

pub fn cam_file() -> Out {
    let p = temp_png("c");
    let ok = matches!(crate::cam::capture_camera(&p), Ok(true));
    if !ok {
        return Out::t("camera capture failed");
    }
    std::thread::sleep(Duration::from_millis(150));
    let b = std::fs::read(&p).unwrap_or_default();
    let _ = std::fs::remove_file(&p);
    if b.is_empty() {
        return Out::t("camera capture failed");
    }
    Out {
        text: String::new(),
        files: vec![("cam.png".into(), b)],
    }
}

// ---------- GDI screen capture ----------
pub fn capture_screen_png(path: &std::path::Path) -> bool {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    type HDC = *mut c_void;
    type HBITMAP = *mut c_void;
    type HWND = *mut c_void;
    type HGDIOBJ = *mut c_void;

    const SRCCOPY: u32 = 0x00CC0020;

    #[link(name = "user32")]
    extern "system" {
        fn GetDesktopWindow() -> HWND;
        fn GetWindowDC(hWnd: HWND) -> HDC;
        fn ReleaseDC(hWnd: HWND, hDC: HDC) -> i32;
        fn GetSystemMetrics(nIndex: i32) -> i32;
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: HDC) -> HDC;
        fn CreateCompatibleBitmap(hdc: HDC, cx: i32, cy: i32) -> HBITMAP;
        fn SelectObject(hdc: HDC, h: HGDIOBJ) -> HGDIOBJ;
        fn BitBlt(hdcDest: HDC, xDest: i32, yDest: i32, w: i32, h: i32, hdcSrc: HDC, xSrc: i32, ySrc: i32, rop: u32) -> i32;
        fn DeleteObject(h: HGDIOBJ) -> i32;
        fn DeleteDC(hdc: HDC) -> i32;
    }

    #[link(name = "gdiplus")]
    extern "system" {
        fn GdiplusStartup(token: *mut usize, input: *const GdiplusStartupInput, output: *mut c_void) -> i32;
        fn GdiplusShutdown(token: usize);
        fn GdipCreateBitmapFromHBITMAP(hbm: HBITMAP, hpal: *mut c_void, bitmap: *mut *mut c_void) -> i32;
        fn GdipDisposeImage(image: *mut c_void) -> i32;
        fn GdipSaveImageToFile(image: *mut c_void, filename: *const u16, clsid: *const CLSID, params: *const c_void) -> i32;
    }

    #[repr(C)]
    struct GdiplusStartupInput {
        version: u32,
        callback: *mut c_void,
        suppress_bg: i32,
        suppress_ext: i32,
    }
    #[repr(C)]
    struct CLSID {
        d1: u32,
        d2: u16,
        d3: u16,
        d4: [u8; 8],
    }

    unsafe {
        let w = GetSystemMetrics(0);
        let h = GetSystemMetrics(1);
        if w <= 0 || h <= 0 {
            return false;
        }
        let hwnd = GetDesktopWindow();
        let screen = GetWindowDC(hwnd);
        if screen.is_null() {
            return false;
        }
        let mem = CreateCompatibleDC(screen);
        if mem.is_null() {
            ReleaseDC(hwnd, screen);
            return false;
        }
        let bmp = CreateCompatibleBitmap(screen, w, h);
        if bmp.is_null() {
            DeleteDC(mem);
            ReleaseDC(hwnd, screen);
            return false;
        }
        let old = SelectObject(mem, bmp as HGDIOBJ);
        if old.is_null() {
            DeleteObject(bmp as HGDIOBJ);
            DeleteDC(mem);
            ReleaseDC(hwnd, screen);
            return false;
        }
        if BitBlt(mem, 0, 0, w, h, screen, 0, 0, SRCCOPY) == 0 {
            SelectObject(mem, old);
            DeleteObject(bmp as HGDIOBJ);
            DeleteDC(mem);
            ReleaseDC(hwnd, screen);
            return false;
        }
        SelectObject(mem, old);
        DeleteDC(mem);
        ReleaseDC(hwnd, screen);

        let mut token = 0usize;
        let input = GdiplusStartupInput {
            version: 1,
            callback: std::ptr::null_mut(),
            suppress_bg: 0,
            suppress_ext: 0,
        };
        if GdiplusStartup(&mut token, &input, std::ptr::null_mut()) != 0 {
            DeleteObject(bmp as HGDIOBJ);
            return false;
        }
        let mut img: *mut c_void = std::ptr::null_mut();
        let st = GdipCreateBitmapFromHBITMAP(bmp, std::ptr::null_mut(), &mut img);
        DeleteObject(bmp as HGDIOBJ);
        if st != 0 || img.is_null() {
            GdiplusShutdown(token);
            return false;
        }
        let clsid = CLSID {
            d1: 0x557CF406,
            d2: 0x1A04,
            d3: 0x11D3,
            d4: [0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E],
        };
        let wide: Vec<u16> = std::ffi::OsStr::new(path.as_os_str())
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let st = GdipSaveImageToFile(img, wide.as_ptr(), &clsid, std::ptr::null());
        let _ = GdipDisposeImage(img);
        GdiplusShutdown(token);
        st == 0
    }
}
