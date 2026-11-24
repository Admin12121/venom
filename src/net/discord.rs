use crate::net;
// Discord REST: per-host channel, message polling, text/multipart replies.
// Rate limits: honors Retry-After / X-RateLimit-Reset-After and pauses while a
// bucket is empty. 429 bodies carry retry_after as a number, not a string.
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::json::{self, Msg};
use crate::net::http::Resp;

pub enum How {
    Named,
    Created,
    Fallback,
}

pub struct Client {
    pub token: String,
    pause: Mutex<Instant>,
    auth: AtomicU32,
}

impl Client {
    pub fn new(token: String) -> Client {
        Client {
            token,
            pause: Mutex::new(Instant::now()),
            auth: AtomicU32::new(0),
        }
    }

    pub fn auth_status(&self) -> u32 {
        self.auth.load(Ordering::Relaxed)
    }

    fn url(&self, path: &str) -> String {
        format!(
            "https://{}{}{}",
            crate::os::config::host(),
            crate::os::config::api(),
            path
        )
    }

    fn wait_pause(&self) {
        let until = *self.pause.lock().unwrap();
        let now = Instant::now();
        if until > now {
            std::thread::sleep(until - now);
        }
    }

    fn pause_for(&self, secs: f64) {
        let d = Duration::from_millis((secs.clamp(0.0, 300.0) * 1000.0) as u64 + 200);
        let mut p = self.pause.lock().unwrap();
        let t = Instant::now() + d;
        if t > *p {
            *p = t;
        }
    }

    pub fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<(&[u8], &str)>,
        cap: usize,
    ) -> Option<Resp> {
        let mut tries = 0;
        loop {
            tries += 1;
            self.wait_pause();
            let headers = vec![
                format!("Authorization: Bot {}", self.token),
                format!("User-Agent: {}", crate::os::config::ua()),
                "Accept: application/json".to_string(),
            ];
            let r = net::http::request(&self.url(path), method, &headers, body, cap)?;

            if r.status == 401 || r.status == 403 {
                self.auth.store(r.status, Ordering::Relaxed);
            } else if (200..300).contains(&r.status) {
                self.auth.store(0, Ordering::Relaxed);
            }

            // Proactive: if the bucket is empty, wait for its reset.
            if r.header("X-RateLimit-Remaining") == Some("0") {
                if let Some(s) = r
                    .header("X-RateLimit-Reset-After")
                    .and_then(|v| v.parse::<f64>().ok())
                {
                    self.pause_for(s);
                }
            }

            match r.status {
                200..=204 => return Some(r),
                429 if tries < 5 => {
                    let wait = r
                        .header("X-RateLimit-Reset-After")
                        .and_then(|v| v.parse::<f64>().ok())
                        .or_else(|| r.header("Retry-After").and_then(|v| v.parse::<f64>().ok()))
                        .or_else(|| {
                            json::num_field(&String::from_utf8_lossy(&r.body), "retry_after")
                        })
                        .unwrap_or(1.5);
                    self.pause_for(wait);
                    continue;
                }
                500..=599 if tries < 3 => {
                    std::thread::sleep(Duration::from_secs(2 * tries as u64));
                    continue;
                }
                _ => return Some(r),
            }
        }
    }

    pub fn messages(&self, chan: &str, after: &str) -> Vec<Msg> {
        let path = format!("/channels/{chan}/messages?limit=50&after={after}");
        let Some(r) = self.call("GET", &path, None, 2 * 1024 * 1024) else {
            return Vec::new();
        };
        if r.status != 200 {
            return Vec::new();
        }
        json::messages(&String::from_utf8_lossy(&r.body))
    }

    pub fn send_text(&self, chan: &str, content: &str) -> Option<String> {
        self.send_inner(chan, None, content)
    }

    /// Send one prebuilt embed object (JSON) with a text header, as a reply.
    pub fn send_embed(&self, chan: &str, to: &str, content: &str, embed: &str) -> Option<String> {
        let body = if to.is_empty() {
            format!("{{\"content\":{},\"embeds\":[{embed}]}}", esc(content))
        } else {
            format!(
                "{{\"content\":{},\"embeds\":[{embed}],\
                 \"message_reference\":{{\"message_id\":\"{to}\"}},\
                 \"allowed_mentions\":{{\"replied_user\":false}}}}",
                esc(content)
            )
        };
        let r = self.call(
            "POST",
            &format!("/channels/{chan}/messages"),
            Some((body.as_bytes(), "application/json")),
            65536,
        )?;
        if r.status != 200 {
            return None;
        }
        json::str_field(&String::from_utf8_lossy(&r.body), "id")
    }

    /// Answer a specific message: Discord threads the reply under it, so a
    /// delayed fleet answer still reads next to the command that caused it.
    pub fn send_reply(&self, chan: &str, to: &str, content: &str) -> Option<String> {
        if to.is_empty() {
            return self.send_text(chan, content);
        }
        self.send_inner(chan, Some(to), content)
    }

    fn send_inner(&self, chan: &str, to: Option<&str>, content: &str) -> Option<String> {
        let mut chunk = String::new();
        let mut cut = false;
        for c in content.chars() {
            if chunk.len() + c.len_utf8() > 1900 {
                cut = true;
                break;
            }
            chunk.push(c);
        }
        if cut {
            chunk.push('…');
        }
        let body = match to {
            Some(id) => format!(
                "{{\"content\":{},\"message_reference\":{{\"message_id\":\"{id}\"}},\
                 \"allowed_mentions\":{{\"replied_user\":false}}}}",
                esc(&chunk)
            ),
            None => format!("{{\"content\":{}}}", esc(&chunk)),
        };
        let r = self.call(
            "POST",
            &format!("/channels/{chan}/messages"),
            Some((body.as_bytes(), "application/json")),
            65536,
        )?;
        if r.status != 200 {
            return None;
        }
        json::str_field(&String::from_utf8_lossy(&r.body), "id")
    }

    pub fn edit_text(&self, chan: &str, msg: &str, content: &str) -> bool {
        let body = format!("{{\"content\":{}}}", esc(content));
        matches!(
            self.call(
                "PATCH",
                &format!("/channels/{chan}/messages/{msg}"),
                Some((body.as_bytes(), "application/json")),
                65536
            )
            .map(|r| r.status),
            Some(200)
        )
    }

    pub fn delete_message(&self, chan: &str, msg: &str) -> bool {
        matches!(
            self.call(
                "DELETE",
                &format!("/channels/{chan}/messages/{msg}"),
                None,
                65536
            )
            .map(|r| r.status),
            Some(204) | Some(200)
        )
    }

    pub fn send_file(&self, chan: &str, name: &str, bytes: &[u8], caption: &str) -> Option<String> {
        let b = format!("------------{}", rid());
        let mut body = Vec::with_capacity(bytes.len() + 512);
        let payload = format!("{{\"content\":{}}}", esc(caption));
        body.extend_from_slice(
            format!(
                "--{b}\r\nContent-Disposition: form-data; name=\"payload_json\"\r\nContent-Type: application/json\r\n\r\n{payload}\r\n--{b}\r\nContent-Disposition: form-data; name=\"files[0]\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
        let ct = format!("multipart/form-data; boundary={b}");
        let r = self.call(
            "POST",
            &format!("/channels/{chan}/messages"),
            Some((&body, &ct)),
            65536,
        )?;
        if r.status != 200 {
            return None;
        }
        json::str_field(&String::from_utf8_lossy(&r.body), "id")
    }

    pub fn download(&self, url: &str, cap: usize) -> Option<Vec<u8>> {
        let r = net::http::request(
            url,
            "GET",
            &[format!("User-Agent: {}", crate::os::config::ua())],
            None,
            cap,
        )?;
        if r.status == 200 {
            Some(r.body)
        } else {
            None
        }
    }

    /// Find our channel by name, create it, or fall back to any usable text
    /// channel when the bot cannot create one.
    pub fn resolve(&self, guild: &str, name: &str) -> Option<(String, How)> {
        let r = self.call(
            "GET",
            &format!("/guilds/{guild}/channels"),
            None,
            2 * 1024 * 1024,
        )?;
        if r.status != 200 {
            return None;
        }
        let body = String::from_utf8_lossy(&r.body).into_owned();
        let mut cat = None;
        let mut hit = None;
        let mut first_text = None;
        for o in json::objects(&body) {
            let Some(n) = json::str_field(o, "name") else {
                continue;
            };
            let ty = json::str_field(o, "type")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let id = json::str_field(o, "id");
            if ty == 4 && n.eq_ignore_ascii_case(&crate::os::config::category()) {
                cat = id.clone();
            }
            if ty == 0 {
                if first_text.is_none() {
                    first_text = id.clone();
                }
                if n.eq_ignore_ascii_case(name) {
                    hit = id;
                }
            }
        }
        if let Some(id) = hit {
            return Some((id, How::Named));
        }

        let cat_id =
            cat.or_else(|| self.create_channel(guild, &crate::os::config::category(), 4, None));
        if let Some(id) = self.create_channel(guild, name, 0, cat_id.as_deref()) {
            return Some((id, How::Created));
        }
        first_text.map(|id| (id, How::Fallback))
    }

    fn create_channel(
        &self,
        guild: &str,
        name: &str,
        ty: u32,
        parent: Option<&str>,
    ) -> Option<String> {
        let body = match parent {
            Some(p) => format!(
                "{{\"name\":{},\"type\":{},\"parent_id\":\"{p}\"}}",
                esc(name),
                ty
            ),
            None => format!("{{\"name\":{},\"type\":{}}}", esc(name), ty),
        };
        let r = self.call(
            "POST",
            &format!("/guilds/{guild}/channels"),
            Some((body.as_bytes(), "application/json")),
            65536,
        )?;
        if r.status != 200 && r.status != 201 {
            return None;
        }
        json::str_field(&String::from_utf8_lossy(&r.body), "id")
    }
}

fn rid() -> String {
    let mut b = [0u8; 8];
    unsafe {
        let _ = windows::Win32::Security::Cryptography::BCryptGenRandom(
            None,
            &mut b,
            windows::Win32::Security::Cryptography::BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        );
    }
    hex(&b)
}

fn hex(b: &[u8]) -> String {
    let mut s = String::new();
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
