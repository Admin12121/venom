//! rundll32 host entry: `rundll32.exe NovaSync.dll,Start`.
//! rundll32 resolves unsuffixed exports to the ANSI signature, so the command
//! tail is a char*. The export blocks, keeping the process (and us) alive.

/// # Safety
/// `cmd` must be null or a NUL-terminated ANSI string valid for the call.
#[no_mangle]
pub unsafe extern "system" fn Start(_hwnd: usize, _inst: usize, cmd: *const u8, _show: i32) {
    let mut args = vec!["rundll32.exe".to_string()];
    if !cmd.is_null() {
        let mut n = 0usize;
        unsafe {
            while *cmd.add(n) != 0 && n < 8192 {
                n += 1;
            }
            let tail = String::from_utf8_lossy(std::slice::from_raw_parts(cmd, n)).into_owned();
            args.extend(tail.split_whitespace().map(|x| x.to_string()));
        }
    }
    crate::cli_args(args);
}
