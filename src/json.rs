// Tolerant scan of Discord JSON. Not a parser: Discord field order is stable
// (id, type, content, channel_id, author, ...), so first-match-on-depth is safe.

fn unesc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            o.push(c);
            continue;
        }
        match it.next() {
            Some('n') => o.push('\n'),
            Some('t') => o.push('\t'),
            Some('r') => o.push('\r'),
            Some('b') => o.push('\x08'),
            Some('f') => o.push('\x0c'),
            Some('u') => {
                let mut h = String::new();
                for _ in 0..4 {
                    if let Some(x) = it.next() {
                        h.push(x);
                    }
                }
                if let Ok(v) = u32::from_str_radix(&h, 16) {
                    if let Some(c) = char::from_u32(v) {
                        o.push(c);
                    }
                }
            }
            Some(x) => o.push(x),
            None => {}
        }
    }
    o
}

fn raw_field<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":\"");
    let i = obj.find(&pat)? + pat.len();
    let b = obj.as_bytes();
    let mut j = i;
    let mut esc = false;
    while j < b.len() {
        let c = b[j];
        if esc {
            esc = false;
        } else if c == b'\\' {
            esc = true;
        } else if c == b'"' {
            return Some(&obj[i..j]);
        }
        j += 1;
    }
    None
}

pub fn str_field(obj: &str, key: &str) -> Option<String> {
    raw_field(obj, key).map(unesc)
}

pub fn objects(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut ins = false;
    let mut esc = false;
    let mut start = 0usize;
    for (i, &c) in b.iter().enumerate() {
        if ins {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                ins = false;
            }
            continue;
        }
        match c {
            b'"' => ins = true,
            b'{' => {
                depth += 1;
                if depth == 1 {
                    start = i;
                }
            }
            b'}' => {
                if depth == 1 {
                    out.push(&s[start..=i]);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    out
}

pub struct Msg {
    pub id: String,
    pub content: String,
    pub author: String,
    pub files: Vec<String>,
}

pub fn messages(body: &str) -> Vec<Msg> {
    let mut v = Vec::new();
    for o in objects(body) {
        let Some(id) = str_field(o, "id") else { continue };
        let author = o
            .find("\"author\":{")
            .and_then(|i| raw_field(&o[i..], "id"))
            .map(unesc)
            .unwrap_or_default();
        let content = str_field(o, "content").unwrap_or_default();
        let mut files = Vec::new();
        for a in objects(&format!("[{}]", extract_attachments(o))) {
            if let Some(u) = str_field(a, "url") {
                files.push(u);
            }
        }
        v.push(Msg {
            id,
            content,
            author,
            files,
        });
    }
    v
}

fn extract_attachments(o: &str) -> &str {
    let Some(i) = o.find("\"attachments\":[") else {
        return "";
    };
    let b = o.as_bytes();
    let mut depth = 0i32;
    let mut ins = false;
    let mut esc = false;
    for (k, &c) in b[i..].iter().enumerate() {
        if ins {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                ins = false;
            }
            continue;
        }
        match c {
            b'"' => ins = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    let a = i + "\"attachments\":[".len();
                    let z = i + k;
                    return &o[a.min(z)..z];
                }
            }
            _ => {}
        }
    }
    ""
}
