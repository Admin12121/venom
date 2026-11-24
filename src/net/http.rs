
// Minimal WinHTTP client: one connection per request, short timeouts, capped reads.
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::Networking::WinHttp::*;

pub fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub struct Resp {
    pub status: u32,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub fn split_url(url: &str) -> Option<(bool, String, String)> {
    let (secure, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return None;
    };
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    Some((secure, host.to_string(), path.to_string()))
}

fn open_session(host: &str, port: u16) -> Option<(*mut core::ffi::c_void, *mut core::ffi::c_void)> {
    unsafe {
        let agent = wide("Mozilla/5.0");
        let sess = WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if sess.is_null() {
            return None;
        }
        // resolve / connect / send / receive
        WinHttpSetTimeouts(sess, 5000, 5000, 8000, 20000);

        let h = wide(host);
        let conn = WinHttpConnect(sess, h.as_ptr(), port, 0);
        if conn.is_null() {
            WinHttpCloseHandle(sess);
            return None;
        }
        Some((sess, conn))
    }
}

unsafe fn query_header(req: *mut core::ffi::c_void, name: &str) -> Option<String> {
    let w = wide(name);
    let mut buf = [0u16; 512];
    let mut len: u32 = (buf.len() * 2) as u32;
    let ok = WinHttpQueryHeaders(
        req,
        WINHTTP_QUERY_CUSTOM,
        w.as_ptr(),
        buf.as_mut_ptr() as *mut core::ffi::c_void,
        &mut len,
        std::ptr::null_mut(),
    );
    if ok == 0 || len < 2 {
        return None;
    }
    let chars = (len / 2) as usize;
    let end = buf[..chars.min(buf.len())]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(chars.min(buf.len()));
    Some(String::from_utf16_lossy(&buf[..end]))
}

const HEADERS: [&str; 5] = [
    "Retry-After",
    "X-RateLimit-Reset-After",
    "X-RateLimit-Remaining",
    "X-RateLimit-Scope",
    "X-RateLimit-Global",
];

/// Blocking; call from a plain thread. Returns None on transport failure.
pub fn request(
    url: &str,
    method: &str,
    headers: &[String],
    body: Option<(&[u8], &str)>,
    cap: usize,
) -> Option<Resp> {
    let (secure, hostport, path) = split_url(url)?;
    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
        None => (hostport, if secure { 443 } else { 80 }),
    };
    unsafe {
        let (sess, conn) = open_session(&host, port)?;

        let verb = wide(method);
        let target = wide(&path);
        let req = WinHttpOpenRequest(
            conn,
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            if secure { WINHTTP_FLAG_SECURE } else { 0 },
        );
        if req.is_null() {
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(sess);
            return None;
        }

        let mut hdr = String::new();
        for h in headers {
            hdr.push_str(h);
            hdr.push_str("\r\n");
        }
        if let Some((_, ct)) = body {
            hdr.push_str("Content-Type: ");
            hdr.push_str(ct);
            hdr.push_str("\r\n");
        }
        let hdr_w = wide(&hdr);

        let (ptr, len) = match body {
            Some((b, _)) => (b.as_ptr() as *const core::ffi::c_void, b.len() as u32),
            None => (std::ptr::null(), 0),
        };

        let ok = if hdr.is_empty() {
            WinHttpSendRequest(req, std::ptr::null(), 0, ptr, len, len, 0)
        } else {
            WinHttpSendRequest(req, hdr_w.as_ptr(), u32::MAX, ptr, len, len, 0)
        };
        if ok == 0 {
            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(sess);
            return None;
        }

        if WinHttpReceiveResponse(req, std::ptr::null_mut()) == 0 {
            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(sess);
            return None;
        }

        let mut status: u32 = 0;
        let mut slen: u32 = 4;
        let _ = WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            &mut status as *mut u32 as *mut core::ffi::c_void,
            &mut slen,
            std::ptr::null_mut(),
        );

        let mut got = Vec::new();
        for name in HEADERS {
            if let Some(v) = query_header(req, name) {
                got.push((name.to_string(), v));
            }
        }

        let mut out = Vec::new();
        loop {
            if out.len() >= cap {
                break;
            }
            let mut read: u32 = 0;
            let mut chunk = vec![0u8; 8192];
            let ok = WinHttpReadData(
                req,
                chunk.as_mut_ptr() as *mut core::ffi::c_void,
                chunk.len() as u32,
                &mut read,
            );
            if ok == 0 || read == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..read as usize]);
        }

        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(sess);
        Some(Resp {
            status,
            headers: got,
            body: out,
        })
    }
}

pub fn get_public_ip() -> Option<String> {
    let url = format!("https://{}/", crate::os::config::ip_host());
    let r = request(&url, "GET", &[], None, 4096)?;
    if r.status != 200 {
        return None;
    }
    let s = String::from_utf8_lossy(&r.body).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}
