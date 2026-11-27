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
                let hex4 = |it: &mut std::str::Chars| -> Option<u32> {
                    let mut h = String::new();
                    for _ in 0..4 {
                        h.push(it.next()?);
                    }
                    u32::from_str_radix(&h, 16).ok()
                };
                if let Some(v) = hex4(&mut it) {
                    if (0xD800..=0xDBFF).contains(&v) {
                        // high surrogate: need the following \uDC00-\uDFFF
                        let mut probe = it.clone();
                        let lo = if probe.next() == Some('\\') && probe.next() == Some('u') {
                            hex4(&mut probe).filter(|l| (0xDC00..=0xDFFF).contains(l))
                        } else {
                            None
                        };
                        match lo {
                            Some(l) => {
                                it = probe;
                                let c = 0x10000 + ((v - 0xD800) << 10) + (l - 0xDC00);
                                if let Some(ch) = char::from_u32(c) {
                                    o.push(ch);
                                }
                            }
                            None => o.push('\u{FFFD}'),
                        }
                    } else if let Some(c) = char::from_u32(v) {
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

/// Index just after the colon for a depth-1 key, or None.
fn value_start(obj: &str, key: &str) -> Option<usize> {
    let b = obj.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let start = i + 1;
                let mut j = start;
                let mut esc = false;
                while j < b.len() {
                    if esc {
                        esc = false;
                    } else if b[j] == b'\\' {
                        esc = true;
                    } else if b[j] == b'"' {
                        break;
                    }
                    j += 1;
                }
                if depth == 1 && &obj[start..j] == key {
                    let mut k = j + 1;
                    while k < b.len() && (b[k] as char).is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < b.len() && b[k] == b':' {
                        k += 1;
                        while k < b.len() && (b[k] as char).is_ascii_whitespace() {
                            k += 1;
                        }
                        return Some(k);
                    }
                }
                i = j + 1;
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    None
}

/// String value for `key` at depth 1 only, so `"id":"` inside content cannot
/// shadow the real field.
fn raw_field<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let vs = value_start(obj, key)?;
    if obj.as_bytes().get(vs) != Some(&b'"') {
        return None;
    }
    let b = obj.as_bytes();
    let mut v = vs + 1;
    let mut esc = false;
    while v < b.len() {
        if esc {
            esc = false;
        } else if b[v] == b'\\' {
            esc = true;
        } else if b[v] == b'"' {
            return Some(&obj[vs + 1..v]);
        }
        v += 1;
    }
    None
}

/// Boolean value for `key` at depth 1 (`true` / `false`).
pub fn bool_field(obj: &str, key: &str) -> Option<bool> {
    let i = value_start(obj, key)?;
    let rest = &obj[i..];
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub fn num_field(obj: &str, key: &str) -> Option<f64> {
    let i = value_start(obj, key)?;
    let rest = &obj[i..];
    let end = rest
        .find(|c: char| {
            !(c.is_ascii_digit() || c == '.' || c == '-' || c == '+' || c == 'e' || c == 'E')
        })
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

/// Raw `{...}` value for `key` at depth 1.
pub fn obj_field<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let vs = value_start(obj, key)?;
    let b = obj.as_bytes();
    if b.get(vs) != Some(&b'{') {
        return None;
    }
    let mut d = 0i32;
    let mut ins = false;
    let mut esc = false;
    let mut i = vs;
    while i < b.len() {
        let c = b[i];
        if ins {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                ins = false;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' => ins = true,
            b'{' => d += 1,
            b'}' => {
                d -= 1;
                if d == 0 {
                    // keep the braces: consumers pass this to parsers that
                    // expect a complete object (and nested obj_field calls)
                    return Some(&obj[vs..=i]);
                }
            }
            _ => {}
        }
        i += 1;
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
    pub chan: String,
    pub content: String,
    pub author: String,
    pub files: Vec<String>,
    /// (index, total) when the command went to a fan-out
    pub pos: Option<(usize, usize)>,
}

pub fn messages(body: &str) -> Vec<Msg> {
    let mut v = Vec::new();
    for o in objects(body) {
        let Some(id) = str_field(o, "id") else {
            continue;
        };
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
            chan: str_field(o, "channel_id").unwrap_or_default(),
            content,
            author,
            files,
            pos: None,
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
