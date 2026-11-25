use std::path::PathBuf;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
};

const UI_FORBIDDEN: u32 = 0x1;

fn dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
    PathBuf::from(base)
        .join(crate::os::config::vendor())
        .join(crate::os::config::app())
}

fn blob_file() -> PathBuf {
    dir().join("state.bin")
}

fn ini_file() -> PathBuf {
    dir().join("state.ini")
}

fn as_blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

fn protect(data: &[u8]) -> Option<Vec<u8>> {
    unsafe {
        let input = as_blob(data);
        let mut out = CRYPT_INTEGER_BLOB::default();
        CryptProtectData(
            &input,
            PCWSTR::null(),
            None,
            None,
            None,
            UI_FORBIDDEN,
            &mut out,
        )
        .ok()?;
        if out.pbData.is_null() {
            return None;
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(out.pbData as *mut core::ffi::c_void));
        Some(v)
    }
}

fn unprotect(data: &[u8]) -> Option<Vec<u8>> {
    unsafe {
        let input = as_blob(data);
        let mut out = CRYPT_INTEGER_BLOB::default();
        CryptUnprotectData(&input, None, None, None, None, UI_FORBIDDEN, &mut out).ok()?;
        if out.pbData.is_null() {
            return None;
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(out.pbData as *mut core::ffi::c_void));
        Some(v)
    }
}

pub struct State {
    map: Vec<(String, String)>,
    dirty: bool,
}

impl State {
    /// DPAPI-protected state. Falls back to a legacy plaintext state.ini.
    pub fn load() -> State {
        let mut map: Vec<(String, String)> = Vec::new();
        let mut raw = std::fs::read(blob_file()).ok().and_then(|b| unprotect(&b));
        if raw.is_none() {
            raw = std::fs::read(ini_file()).ok();
        }
        if let Some(bytes) = raw {
            for line in String::from_utf8_lossy(&bytes).lines() {
                if let Some((k, v)) = line.split_once('=') {
                    let k = k.trim().to_string();
                    if let Some(e) = map.iter_mut().find(|(x, _)| *x == k) {
                        e.1 = v.trim().to_string();
                    } else {
                        map.push((k, v.trim().to_string()));
                    }
                }
            }
        }
        State { map, dirty: false }
    }

    pub fn get(&self, k: &str) -> Option<String> {
        self.map
            .iter()
            .find(|(x, _)| x == k)
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
    }

    pub fn set(&mut self, k: &str, v: &str) {
        match self.map.iter_mut().find(|(x, _)| x == k) {
            Some(e) => e.1 = v.to_string(),
            None => self.map.push((k.to_string(), v.to_string())),
        }
        self.dirty = true;
    }

    pub fn prefixed(&self, p: &str) -> Vec<(String, String)> {
        self.map
            .iter()
            .filter(|(k, _)| k.starts_with(p))
            .map(|(k, v)| (k[p.len()..].to_string(), v.clone()))
            .collect()
    }

    pub fn del(&mut self, k: &str) {
        self.map.retain(|(x, _)| x != k);
        self.dirty = true;
    }

    pub fn flush(&mut self) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        self.save();
    }

    fn save(&self) {
        let _ = std::fs::create_dir_all(dir());
        let mut out = String::new();
        for (k, v) in &self.map {
            out.push_str(k);
            out.push('=');
            out.push_str(v);
            out.push('\n');
        }
        let _ = std::fs::remove_file(ini_file());
        match protect(out.as_bytes()) {
            Some(enc) => {
                let _ = std::fs::write(blob_file(), enc);
            }
            None => {
                let _ = std::fs::write(ini_file(), out);
            }
        }
    }
}

pub fn state_dir() -> PathBuf {
    dir()
}

pub fn scrub() {
    let _ = std::fs::remove_file(blob_file());
    let _ = std::fs::remove_file(ini_file());
    let _ = std::fs::remove_file(dir().join("update.exe"));
    let _ = std::fs::remove_file(dir().join("crash.txt"));
    let _ = std::fs::remove_dir(dir());
}
