//! Remote DLL load: OpenProcess + VirtualAllocEx + CreateRemoteThread(LoadLibraryW).
//! Classic T1055.002-style module injection into a process we own on the host.
use std::path::Path;

use windows::core::w;
use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows::Win32::System::Threading::{
    CreateRemoteThread, GetExitCodeThread, OpenProcess, WaitForSingleObject,
    LPTHREAD_START_ROUTINE, PROCESS_CREATE_THREAD, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION,
    PROCESS_VM_WRITE,
};

use crate::net::http::wide;

/// Load `dll` into `pid`. Returns the remote module base.
pub fn inject(pid: u32, dll: &Path) -> Result<usize, String> {
    let access =
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE;
    unsafe {
        let proc = OpenProcess(access, false, pid).map_err(|e| format!("OpenProcess: {e}"))?;
        let result = (|| {
            let k32 = GetModuleHandleW(w!("kernel32.dll")).map_err(|e| format!("kernel32: {e}"))?;
            let load = GetProcAddress(k32, windows::core::s!("LoadLibraryW"))
                .ok_or_else(|| "no LoadLibraryW".to_string())?;
            let start: LPTHREAD_START_ROUTINE = Some(std::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                unsafe extern "system" fn(*mut core::ffi::c_void) -> u32,
            >(load));

            let bytes = wide(&dll.display().to_string());
            let len = bytes.len() * 2;
            let remote = VirtualAllocEx(proc, None, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if remote.is_null() {
                return Err("VirtualAllocEx failed".into());
            }
            let mut written = 0usize;
            if let Err(e) = WriteProcessMemory(
                proc,
                remote,
                bytes.as_ptr() as *const _,
                len,
                Some(&mut written),
            ) {
                let _ = VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
                return Err(format!("WriteProcessMemory: {e}"));
            }

            let thread =
                match CreateRemoteThread(proc, None, 0, start, Some(remote as *const _), 0, None) {
                    Ok(t) => t,
                    Err(e) => {
                        let _ = VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
                        return Err(format!("CreateRemoteThread: {e}"));
                    }
                };
            let wait = WaitForSingleObject(thread, 10_000);
            let mut code: u32 = 0;
            let _ = GetExitCodeThread(thread, &mut code);
            let _ = CloseHandle(thread);
            let _ = VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
            if wait == WAIT_TIMEOUT {
                return Err("remote thread timed out".into());
            }
            if wait != WAIT_OBJECT_0 || code == 0 {
                return Err(
                    "LoadLibrary returned 0 (bad path, wrong bitness or already loaded)".into(),
                );
            }
            Ok(code as usize)
        })();
        let _ = CloseHandle(proc);
        result
    }
}

/// Loaded modules of a process, for verifying an injection.
pub fn modules(pid: u32) -> String {
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid) else {
            return "module snapshot failed (wrong pid or access)".into();
        };
        let mut me = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        let mut out = Vec::new();
        if Module32FirstW(snap, &mut me).is_ok() {
            loop {
                let end = me.szModule.iter().position(|&c| c == 0).unwrap_or(0);
                out.push(format!(
                    "{:016x} {}",
                    me.modBaseAddr as usize,
                    String::from_utf16_lossy(&me.szModule[..end])
                ));
                if Module32NextW(snap, &mut me).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        out.join("\n")
    }
}
