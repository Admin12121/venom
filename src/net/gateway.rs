use crate::os;
// Discord gateway client over WinHTTP WebSocket (no extra crates, native TLS).
// Event-driven: one WSS session, server-dictated heartbeats, RESUME on drops.
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::*;

use crate::json::{self, Msg};

pub const CLOSE_NORMAL: u16 = 1000;

struct Sock(isize);
unsafe impl Send for Sock {}
unsafe impl Sync for Sock {}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub struct Session {
    pub seq: u64,
    pub sid: String,
    pub own: String,
}

struct Ws {
    sess: *mut core::ffi::c_void,
    conn: *mut core::ffi::c_void,
    req: *mut core::ffi::c_void,
    sock: *mut core::ffi::c_void,
}

impl Ws {
    fn connect() -> Result<Ws, String> {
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
                return Err(format!("WinHttpOpen err {}", GetLastError()));
            }
            // connect / send / receive
            WinHttpSetTimeouts(sess, 8000, 8000, 10000, 120_000);

            let host = wide(&os::config::gateway());
            let conn = WinHttpConnect(sess, host.as_ptr(), 443, 0);
            if conn.is_null() {
                let e = GetLastError();
                WinHttpCloseHandle(sess);
                return Err(format!("WinHttpConnect({}) err {e}", os::config::gateway()));
            }
            let verb = wide("GET");
            let target = wide("/?v=10&encoding=json");
            let req = WinHttpOpenRequest(
                conn,
                verb.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                WINHTTP_FLAG_SECURE,
            );
            if req.is_null() {
                let e = GetLastError();
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(sess);
                return Err(format!("WinHttpOpenRequest err {e}"));
            }
            if WinHttpSetOption(
                req,
                WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET,
                std::ptr::null(),
                0,
            ) == 0
            {
                let e = GetLastError();
                WinHttpCloseHandle(req);
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(sess);
                return Err(format!("upgrade option err {e}"));
            }
            if WinHttpSendRequest(req, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) == 0 {
                let e = GetLastError();
                WinHttpCloseHandle(req);
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(sess);
                return Err(format!("send err {e}"));
            }
            if WinHttpReceiveResponse(req, std::ptr::null_mut()) == 0 {
                let e = GetLastError();
                WinHttpCloseHandle(req);
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(sess);
                return Err(format!("receive response err {e}"));
            }
            let sock = WinHttpWebSocketCompleteUpgrade(req, 0);
            if sock.is_null() {
                let e = GetLastError();
                WinHttpCloseHandle(req);
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(sess);
                return Err(format!("complete upgrade err {e}"));
            }
            Ok(Ws {
                sess,
                conn,
                req,
                sock,
            })
        }
    }

    fn send(&self, text: &str) -> bool {
        unsafe {
            WinHttpWebSocketSend(
                self.sock,
                WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
                text.as_ptr() as *const core::ffi::c_void,
                text.len() as u32,
            ) == 0
        }
    }

    fn recv(&self) -> Recv {
        let mut buf = vec![0u8; 64 * 1024];
        let mut read: u32 = 0;
        let mut ty: WINHTTP_WEB_SOCKET_BUFFER_TYPE = 0;
        let rc = unsafe {
            WinHttpWebSocketReceive(
                self.sock,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                buf.len() as u32,
                &mut read,
                &mut ty,
            )
        };
        if rc != 0 {
            return Recv::Dead;
        }
        if ty == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE {
            // the close frame payload is status (network order) + reason.
            // Wine sends no payload, so an unknown code stays 0 (retryable).
            let code = if read >= 2 {
                u16::from_be_bytes([buf[0], buf[1]])
            } else {
                0
            };
            if std::env::var_os("EVDEBUG").is_some() {
                eprintln!("close code={code} raw={read}");
            }
            return Recv::Closed(code);
        }
        buf.truncate(read as usize);
        Recv::Data(String::from_utf8_lossy(&buf).into_owned(), ty)
    }

    fn close(&self, code: u16) {
        unsafe {
            let _ = WinHttpWebSocketClose(self.sock, code, std::ptr::null(), 0);
        }
    }
}

impl Drop for Ws {
    fn drop(&mut self) {
        unsafe {
            WinHttpCloseHandle(self.sock);
            WinHttpCloseHandle(self.req);
            WinHttpCloseHandle(self.conn);
            WinHttpCloseHandle(self.sess);
        }
    }
}

enum Recv {
    Data(String, i32),
    Closed(u16),
    Dead,
}

/// Why a session ended.
pub enum End {
    /// clean night/sleep quiesce; reconnect when allowed
    Quiesce,
    /// resumeable drop; exponential backoff
    Retry,
    /// token or intents rejected; wait long
    Fatal(u16),
}

fn fatal(code: u16) -> bool {
    matches!(code, 4004 | 4010 | 4011 | 4012 | 4013 | 4014)
}

fn identify(sess: &Session, token: &str) -> String {
    if !sess.sid.is_empty() && sess.seq > 0 {
        return format!(
            "{{\"op\":6,\"d\":{{\"token\":\"{token}\",\"session_id\":\"{}\",\"seq\":{}}}}}",
            sess.sid, sess.seq
        );
    }
    format!(
        "{{\"op\":2,\"d\":{{\"token\":\"{token}\",\"intents\":33281,\"properties\":{{\"os\":\"windows\",\"browser\":\"Chrome\",\"device\":\"Chrome\"}}}}}}"
    )
}

/// Run one gateway session. Returns Ok(()) for a clean quiesce (night window),
/// Err(()) for a failure the caller should back off from.
/// Append a gateway diagnostics line to debug.log (and stderr under GWDEBUG).
pub fn glog(msg: &str) {
    let line = format!("{} gateway: {msg}\n", crate::app::util::hhmm());
    let p = crate::os::state::state_dir().join("debug.log");
    let _ = std::fs::create_dir_all(crate::os::state::state_dir());
    use std::io::Write;
    if std::fs::metadata(&p)
        .map(|m| m.len() > 256 * 1024)
        .unwrap_or(false)
    {
        let _ = std::fs::remove_file(&p);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&p)
    {
        let _ = f.write_all(line.as_bytes());
    }
    if std::env::var_os("GWDEBUG").is_some() {
        eprint!("{line}");
    }
}

/// One-shot connectivity probe for --check: connect and immediately drop.
pub fn probe() -> Result<(), String> {
    Ws::connect().map(|_| ())
}

pub fn run(
    token: &str,
    sess: &mut Session,
    tx: &std::sync::mpsc::Sender<Msg>,
    quiet: &dyn Fn() -> bool,
    cursor: &mut String,
    own: &std::sync::Arc<std::sync::Mutex<String>>,
) -> End {
    let ws = match Ws::connect() {
        Ok(w) => w,
        Err(e) => {
            glog(&format!("connect: {e}"));
            return End::Retry;
        }
    };
    glog("connect: ok");

    let interval = Arc::new(AtomicU64::new(0));
    let acked = Arc::new(AtomicU64::new(0));
    let seqv = Arc::new(AtomicU64::new(sess.seq));
    let stop = Arc::new(AtomicBool::new(false));
    let sock = Arc::new(Sock(ws.sock as isize));

    let mut hb: Option<std::thread::JoinHandle<()>> = None;
    let mut first = true;
    let mut pending = String::new();

    loop {
        match ws.recv() {
            Recv::Dead => {
                stop.store(true, Ordering::Relaxed);
                if let Some(h) = hb.take() {
                    let _ = h.join();
                }
                return End::Retry;
            }
            Recv::Closed(code) => {
                stop.store(true, Ordering::Relaxed);
                glog(&format!("close {code}"));
                // these codes mean the resume id is worthless: start clean
                if matches!(code, 4000 | 4007 | 4009) {
                    sess.sid.clear();
                    sess.seq = 0;
                }
                return if fatal(code) {
                    End::Fatal(code)
                } else if code == 1000 || code == 1001 {
                    End::Quiesce
                } else {
                    End::Retry
                };
            }
            Recv::Data(text, ty) => {
                pending.push_str(&text);
                if ty == WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE
                    || ty == WINHTTP_WEB_SOCKET_BINARY_FRAGMENT_BUFFER_TYPE
                {
                    continue;
                }
                let text = std::mem::take(&mut pending);
                let op = json::num_field(&text, "op").unwrap_or(-1.0) as i64;
                if std::env::var_os("GWDEBUG").is_some() {
                    let t = json::str_field(&text, "t").unwrap_or_default();
                    eprintln!("gw op={op} t={t} len={}", text.len());
                }
                match op {
                    10 => {
                        let iv =
                            json::num_field(&text, "heartbeat_interval").unwrap_or(41_250.0) as u64;
                        interval.store(iv, Ordering::Relaxed);
                        if first {
                            first = false;
                            identify(sess, token);
                            if !ws.send(&identify(sess, token)) {
                                break;
                            }
                        }
                        if hb.is_none() {
                            let sock = sock.clone();
                            let stop = stop.clone();
                            let interval = interval.clone();
                            let acked = acked.clone();
                            let seqv = seqv.clone();
                            hb = Some(std::thread::spawn(move || {
                                // jitter the first beat per protocol
                                let iv = interval.load(Ordering::Relaxed).max(1000);
                                let frac = (std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.subsec_nanos())
                                    .unwrap_or(0)
                                    % 1000) as u64;
                                std::thread::sleep(Duration::from_millis(iv * frac / 1000));
                                let mut last_ack = acked.load(Ordering::Relaxed);
                                while !stop.load(Ordering::Relaxed) {
                                    let iv = interval.load(Ordering::Relaxed).max(1000);
                                    let beat = Instant::now();
                                    let sq = seqv.load(Ordering::Relaxed);
                                    let msg = if sq > 0 {
                                        format!("{{\"op\":1,\"d\":{sq}}}")
                                    } else {
                                        "{\"op\":1,\"d\":null}".to_string()
                                    };
                                    let s = Sock(sock.0);
                                    let ok = unsafe {
                                        WinHttpWebSocketSend(
                                            s.0 as *mut core::ffi::c_void,
                                            WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE,
                                            msg.as_ptr() as *const core::ffi::c_void,
                                            msg.len() as u32,
                                        ) == 0
                                    };
                                    if !ok {
                                        return;
                                    }
                                    while beat.elapsed() < Duration::from_millis(iv) {
                                        if stop.load(Ordering::Relaxed) {
                                            return;
                                        }
                                        std::thread::sleep(Duration::from_millis(200));
                                    }
                                    if acked.load(Ordering::Relaxed) == last_ack {
                                        // no ACK: link is dead, force the reader out
                                        unsafe {
                                            let _ = WinHttpWebSocketClose(
                                                s.0 as *mut core::ffi::c_void,
                                                4000,
                                                std::ptr::null(),
                                                0,
                                            );
                                        }
                                        return;
                                    }
                                    last_ack = acked.load(Ordering::Relaxed);
                                }
                            }));
                        }
                    }
                    11 => {
                        acked.fetch_add(1, Ordering::Relaxed);
                    }
                    1 => {
                        let seq = if sess.seq > 0 {
                            format!("{}", sess.seq)
                        } else {
                            "null".into()
                        };
                        let _ = ws.send(&format!("{{\"op\":1,\"d\":{seq}}}"));
                    }
                    7 => {
                        stop.store(true, Ordering::Relaxed);
                        ws.close(4000);
                        break;
                    }
                    9 => {
                        let resumable = json::bool_field(&text, "d").unwrap_or(false);
                        glog(&format!("invalid session (resumable={resumable})"));
                        if !resumable {
                            sess.sid.clear();
                            sess.seq = 0;
                        }
                        stop.store(true, Ordering::Relaxed);
                        ws.close(4000);
                        break;
                    }
                    0 => {
                        if let Some(s) = json::num_field(&text, "s") {
                            sess.seq = s as u64;
                            seqv.store(sess.seq, Ordering::Relaxed);
                        }
                        let t = json::str_field(&text, "t").unwrap_or_default();
                        if t == "READY" {
                            if let Some(d) = json::obj_field(&text, "d") {
                                if let Some(u) = json::obj_field(d, "user") {
                                    sess.own = json::str_field(u, "id").unwrap_or_default();
                                    *own.lock().unwrap() = sess.own.clone();
                                }
                                sess.sid = json::str_field(d, "session_id").unwrap_or_default();
                            }
                        } else if t == "RESUMED" {
                            // nothing to do
                        } else if t == "MESSAGE_CREATE" {
                            if let Some(d) = json::obj_field(&text, "d") {
                                for m in json::messages(&format!("[{d}]")) {
                                    *cursor = m.id.clone();
                                    let _ = tx.send(m);
                                }
                            }
                        }
                    }
                    _ => {}
                }
                if quiet() {
                    stop.store(true, Ordering::Relaxed);
                    ws.close(CLOSE_NORMAL);
                    break;
                }
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    if let Some(h) = hb {
        let _ = h.join();
    }
    // never dispatched: treat as retryable, the caller backs off
    End::Retry
}
