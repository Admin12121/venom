// Discord REST: per-host channel, message polling, text/multipart replies.
use std::time::Duration;

use crate::json::{self, Msg};
use crate::winhttp::{self, Resp};

pub struct Client {
    pub token: String,
    pub own: String,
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

impl Client {
    fn url(&self, path: &str) -> String {
        format!("https://{}{}{}", crate::config::host(), crate::config::api(), path)
    }

    pub fn call(&self, method: &str, path: &str, body: Option<(&[u8], &str)>, cap: usize) -> Option<Resp> {
        let mut tries = 0;
        loop {
            tries += 1;
            let headers = vec![
                format!("Authorization: Bot {}", self.token),
                format!("User-Agent: {}", crate::config::ua()),
                "Accept: application/json".to_string(),
            ];
            let r = winhttp::request(&self.url(path), method, &headers, body, cap)?;
            match r.status {
                200..=204 => return Some(r),
                429 if tries < 4 => {
                    let wait = json::str_field(&String::from_utf8_lossy(&r.body), "retry_after")
                        .and_then(|v| v.parse::<f64>().ok())
                        .unwrap_or(1.5);
                    std::thread::sleep(Duration::from_millis((wait * 1000.0) as u64 + 250));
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

    pub fn me(&self) -> Option<String> {
        let r = self.call("GET", "/users/@me", None, 65536)?;
        json::str_field(&String::from_utf8_lossy(&r.body), "id")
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
        let mut chunk = String::new();
        for c in content.chars() {
            chunk.push(c);
            if chunk.len() >= 1900 {
                break;
            }
        }
        let body = format!("{{\"content\":{}}}", esc(&chunk));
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
        let r = winhttp::request(
            url,
            "GET",
            &[format!("User-Agent: {}", crate::config::ua())],
            None,
            cap,
        )?;
        if r.status == 200 {
            Some(r.body)
        } else {
            None
        }
    }

    /// Find our channel by name, or create category+channel.
    pub fn resolve_channel(&self, guild: &str, name: &str) -> Option<String> {
        let r = self.call("GET", &format!("/guilds/{guild}/channels"), None, 2 * 1024 * 1024)?;
        if r.status != 200 {
            return None;
        }
        let body = String::from_utf8_lossy(&r.body).into_owned();
        let mut cat = None;
        let mut hit = None;
        for o in json::objects(&body) {
            let Some(n) = json::str_field(o, "name") else { continue };
            let ty = json::str_field(o, "type").and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
            if ty == 4 && n.eq_ignore_ascii_case(&crate::config::category()) {
                cat = json::str_field(o, "id");
            }
            if ty == 0 && n.eq_ignore_ascii_case(name) {
                hit = json::str_field(o, "id");
            }
        }
        if let Some(id) = hit {
            return Some(id);
        }

        let cat_id = match cat {
            Some(c) => Some(c),
            None => self.create_channel(guild, &crate::config::category(), Some(4), None),
        };
        self.create_channel(guild, name, Some(0), cat_id.as_deref())
    }

    fn create_channel(&self, guild: &str, name: &str, ty: Option<u32>, parent: Option<&str>) -> Option<String> {
        let mut body = format!("{{\"name\":{},\"type\":{}}}", esc(name), ty.unwrap_or(0));
        if let Some(p) = parent {
            body = format!("{{\"name\":{},\"type\":{},\"parent_id\":\"{p}\"}}", esc(name), ty.unwrap_or(0));
        }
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

fn esc(s: &str) -> String {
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
