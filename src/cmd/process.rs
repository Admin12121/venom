//! Child creation: spoofed parent, job objects, capped pipes, kill.

use std::fs::File;
use std::io::Read;
use std::os::windows::io::FromRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, SetHandleInformation, GENERIC_READ, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Globalization::{MultiByteToWideChar, WideCharToMultiByte, CP_OEMCP, CP_UTF8};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, OpenProcess, ResumeThread, UpdateProcThreadAttribute,
    WaitForSingleObject, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_CREATE_PROCESS, PROCESS_INFORMATION, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use super::shell::parse_cmdline;
use super::Out;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CAP: usize = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(180);

pub(super) fn oem_decode(b: &[u8]) -> String {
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
static RUN_JOB: std::sync::Mutex<Option<isize>> = std::sync::Mutex::new(None);

/// Terminate whatever is currently running (called from !kill).
pub fn kill_running() -> bool {
    let g = RUN_JOB.lock().unwrap();
    match *g {
        Some(h) => unsafe { TerminateJobObject(HANDLE(h), 137).is_ok() },
        None => false,
    }
}

struct Job(HANDLE);
impl Drop for Job {
    fn drop(&mut self) {
        *RUN_JOB.lock().unwrap() = None;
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

type Pumped = Arc<Mutex<(Vec<u8>, bool)>>;

// Keeps draining after CAP so the child never sees a closed pipe; extra bytes
// are dropped and the truncation flag is set.
fn pump<R: Read + Send + 'static>(mut r: R) -> (Pumped, std::thread::JoinHandle<()>) {
    let buf = Arc::new(Mutex::new((Vec::new(), false)));
    let b2 = buf.clone();
    let h = std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        loop {
            match r.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut g = b2.lock().unwrap();
                    let room = CAP.saturating_sub(g.0.len());
                    if room >= n {
                        g.0.extend_from_slice(&chunk[..n]);
                    } else {
                        g.0.extend_from_slice(&chunk[..room]);
                        g.1 = true;
                    }
                }
                Err(_) => break,
            }
        }
    });
    (buf, h)
}

fn run_process_std_io(
    argv: &[String],
    input: Option<Vec<u8>>,
) -> (i32, Vec<u8>, Vec<u8>, bool, bool) {
    if argv.is_empty() {
        return (0, Vec::new(), Vec::new(), false, false);
    }
    let mut cmd = Command::new(&argv[0]);
    for a in &argv[1..] {
        cmd.arg(a);
    }
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let msg = if e.kind() == std::io::ErrorKind::NotFound {
                format!("not found: {}", argv[0])
            } else {
                format!("{e}")
            };
            return (127, Vec::new(), msg.into_bytes(), false, false);
        }
    };

    let job = make_job();
    if let Some(j) = &job {
        *RUN_JOB.lock().unwrap() = Some(j.0 .0);
        unsafe {
            if let Ok(p) = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, child.id()) {
                let _ = AssignProcessToJobObject(j.0, p);
                let _ = CloseHandle(p);
            }
        }
    }

    if let Some(bytes) = input {
        use std::io::Write;
        let mut si = child.stdin.take().unwrap();
        std::thread::spawn(move || {
            let _ = si.write_all(&bytes);
        });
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
    (code, so.0, se.0, timed_out, so.1 || se.1)
}

fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut o = String::from("\"");
    let mut bs = 0usize;
    for c in a.chars() {
        match c {
            '\\' => {
                bs += 1;
                o.push('\\');
            }
            '"' => {
                o.push_str(&"\\".repeat(bs + 1));
                o.push('"');
                bs = 0;
            }
            _ => {
                bs = 0;
                o.push(c);
            }
        }
    }
    o.push_str(&"\\".repeat(bs));
    o.push('"');
    o
}

fn build_cmdline(argv: &[String]) -> Vec<u16> {
    let mut s = String::new();
    for (i, a) in argv.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&quote_arg(a));
    }
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Any explorer.exe: children get it as their parent (T1134.004).
fn explorer_handle() -> Option<HANDLE> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = None;
        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                let end = pe.szExeFile.iter().position(|&c| c == 0).unwrap_or(0);
                if String::from_utf16_lossy(&pe.szExeFile[..end])
                    .eq_ignore_ascii_case("explorer.exe")
                {
                    if let Ok(h) = OpenProcess(PROCESS_CREATE_PROCESS, false, pe.th32ProcessID) {
                        found = Some(h);
                        break;
                    }
                }
                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        found
    }
}
struct Spawned {
    proc: HANDLE,
    out: File,
    err: File,
}

/// CreateProcessW with inherited pipes and a spoofed parent (explorer.exe).
fn spawn_spoofed(argv: &[String], input: Option<Vec<u8>>) -> Option<Spawned> {
    unsafe {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: windows::Win32::Foundation::BOOL(1),
        };
        let (mut or, mut ow) = (HANDLE::default(), HANDLE::default());
        let (mut er, mut ew) = (HANDLE::default(), HANDLE::default());
        if CreatePipe(&mut or, &mut ow, Some(&sa), 0).is_err() {
            return None;
        }
        if CreatePipe(&mut er, &mut ew, Some(&sa), 0).is_err() {
            return None;
        }
        // read ends stay in this process only
        if SetHandleInformation(or, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)).is_err()
            || SetHandleInformation(er, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)).is_err()
        {
            return None;
        }
        // stdin: piped from the caller's bytes, or NUL
        let mut in_r = HANDLE::default();
        let mut in_w = HANDLE::default();
        let nul;
        if input.is_some() {
            if CreatePipe(&mut in_r, &mut in_w, Some(&sa), 0).is_err() {
                return None;
            }
            let _ = SetHandleInformation(in_r, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0));
            nul = HANDLE::default();
        } else {
            match CreateFileW(
                w!("NUL"),
                GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                Some(&sa),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            ) {
                Ok(h) => nul = h,
                Err(_) => return None,
            }
        }

        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = if input.is_some() { in_r } else { nul };
        si.StartupInfo.hStdOutput = ow;
        si.StartupInfo.hStdError = ew;

        let mut size = 0usize;
        let null_list = LPPROC_THREAD_ATTRIBUTE_LIST(std::ptr::null_mut());
        let _ = InitializeProcThreadAttributeList(null_list, 2, 0, &mut size);
        let mut buf = vec![0u8; size];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(buf.as_mut_ptr() as *mut core::ffi::c_void);
        if InitializeProcThreadAttributeList(list, 2, 0, &mut size).is_err() {
            let _ = CloseHandle(nul);
            return None;
        }
        si.lpAttributeList = list;
        // Wine inherits handles from the attributed parent and loses our pipes;
        // real Windows inherits from the creator, so spoofing stays enabled there.
        let parent = if std::env::var_os("SPAWN_NOPARENT").is_some() || crate::app::util::on_wine()
        {
            None
        } else {
            explorer_handle()
        };
        if std::env::var_os("SPAWN_DEBUG").is_some() {
            eprintln!("spawn: explorer={:?}", parent.map(|h| h.0));
        }
        if let Some(p) = parent {
            let r = UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_PARENT_PROCESS as usize,
                Some(&p as *const HANDLE as *const core::ffi::c_void),
                std::mem::size_of::<HANDLE>(),
                None,
                None,
            );
            if std::env::var_os("SPAWN_DEBUG").is_some() {
                eprintln!("spawn: update attr = {r:?}");
            }
        }
        // explicit inherit list: only the three std handles cross over
        let mut inherit = [si.StartupInfo.hStdInput, ow, ew];
        let _ = UpdateProcThreadAttribute(
            list,
            0,
            windows::Win32::System::Threading::PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            Some(inherit.as_mut_ptr() as *const core::ffi::c_void),
            inherit.len() * std::mem::size_of::<HANDLE>(),
            None,
            None,
        );

        let mut cmdline = build_cmdline(argv);
        let mut pi = PROCESS_INFORMATION::default();
        let r = CreateProcessW(
            PCWSTR::null(),
            PWSTR(cmdline.as_mut_ptr()),
            None,
            None,
            true,
            EXTENDED_STARTUPINFO_PRESENT
                | windows::Win32::System::Threading::CREATE_NO_WINDOW
                | windows::Win32::System::Threading::CREATE_SUSPENDED,
            None,
            PCWSTR::null(),
            &si.StartupInfo,
            &mut pi,
        );
        DeleteProcThreadAttributeList(list);
        let _ = CloseHandle(ow);
        let _ = CloseHandle(ew);
        if input.is_some() {
            let _ = CloseHandle(in_r);
        } else {
            let _ = CloseHandle(nul);
        }
        if let Some(p) = parent {
            let _ = CloseHandle(p);
        }
        if std::env::var_os("SPAWN_DEBUG").is_some() {
            eprintln!("spawn: create = {r:?} pid={}", pi.dwProcessId);
            if let Ok(sn) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                let mut q = PROCESSENTRY32W {
                    dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                    ..Default::default()
                };
                if Process32FirstW(sn, &mut q).is_ok() {
                    loop {
                        if q.th32ProcessID == pi.dwProcessId {
                            eprintln!("spawn: peb parent={}", q.th32ParentProcessID);
                            break;
                        }
                        if Process32NextW(sn, &mut q).is_err() {
                            break;
                        }
                    }
                }
                let _ = CloseHandle(sn);
            }
        }
        r.ok()?;
        if let Some(bytes) = input {
            if !bytes.is_empty() {
                std::thread::spawn(move || {
                    let mut off = 0usize;
                    while off < bytes.len() {
                        let n = (bytes.len() - off).min(32 * 1024);
                        let mut wrote = 0u32;
                        let ok = {
                            windows::Win32::Storage::FileSystem::WriteFile(
                                in_w,
                                Some(&bytes[off..off + n]),
                                Some(&mut wrote),
                                None,
                            )
                        };
                        if ok.is_err() || wrote == 0 {
                            break;
                        }
                        off += wrote as usize;
                    }
                    let _ = CloseHandle(in_w);
                });
            } else {
                let _ = CloseHandle(in_w);
            }
        }
        let _ = ResumeThread(pi.hThread);
        let _ = CloseHandle(pi.hThread);
        Some(Spawned {
            proc: pi.hProcess,
            out: File::from_raw_handle(or.0 as std::os::windows::io::RawHandle),
            err: File::from_raw_handle(er.0 as std::os::windows::io::RawHandle),
        })
    }
}

fn reap(sp: Spawned) -> (i32, Vec<u8>, Vec<u8>, bool, bool) {
    let job = make_job();
    if let Some(j) = &job {
        *RUN_JOB.lock().unwrap() = Some(j.0 .0);
        unsafe {
            let _ = AssignProcessToJobObject(j.0, sp.proc);
        }
    }
    let (out, jo) = pump(sp.out);
    let (err, je) = pump(sp.err);
    let start = Instant::now();
    let mut timed_out = false;
    let code = loop {
        match unsafe { WaitForSingleObject(sp.proc, 25) } {
            WAIT_OBJECT_0 => {
                let mut c: u32 = 0;
                let _ = unsafe { GetExitCodeProcess(sp.proc, &mut c) };
                break c as i32;
            }
            WAIT_TIMEOUT => {
                if start.elapsed() > TIMEOUT {
                    timed_out = true;
                    if let Some(j) = &job {
                        unsafe {
                            let _ = TerminateJobObject(j.0, 1);
                        }
                    } else {
                        unsafe {
                            let _ =
                                windows::Win32::System::Threading::TerminateProcess(sp.proc, 124);
                        }
                    }
                    let _ = unsafe { WaitForSingleObject(sp.proc, 5000) };
                    break 124;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => break 1,
        }
    };
    drop(job);
    let _ = unsafe { CloseHandle(sp.proc) };
    let _ = jo.join();
    let _ = je.join();
    let so = out.lock().unwrap().clone();
    let se = err.lock().unwrap().clone();
    (code, so.0, se.0, timed_out, so.1 || se.1)
}

pub fn run_process(argv: &[String]) -> (i32, Vec<u8>, Vec<u8>, bool, bool) {
    run_process_io(argv, None)
}

/// Same as run_process but with optional stdin bytes.
pub fn run_process_io(
    argv: &[String],
    input: Option<Vec<u8>>,
) -> (i32, Vec<u8>, Vec<u8>, bool, bool) {
    if argv.is_empty() {
        return (0, Vec::new(), Vec::new(), false, false);
    }
    match spawn_spoofed(argv, input.clone()) {
        Some(sp) => reap(sp),
        None => run_process_std_io(argv, input),
    }
}
pub fn run_line(line: &str) -> Out {
    let parts = parse_cmdline(line);
    if parts.is_empty() {
        return Out::default();
    }
    let (code, so, se, to, trunc) = run_process(&parts);
    let mut s = oem_decode(&so);
    if !se.is_empty() {
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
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
