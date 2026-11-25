//! Target grammar: ids, tags, groups, host globs, `all`, `last`, exclusions.
//! Resolution is local — every agent decides only whether it is in the set.

pub struct Me {
    pub node: String,
    pub tag: String,
    pub host: String,
    pub user: String,
}

pub struct Hit {
    /// position when the set is an explicit list, 0 when it is `all`
    pub index: usize,
    pub total: usize,
    /// the set was plain `all` (no confirmation bang)
    pub plain_all: bool,
}

fn glob(pat: &str, s: &str) -> bool {
    let lead = pat.starts_with('*');
    let trail = pat.ends_with('*');
    let parts: Vec<&str> = pat.split('*').filter(|p| !p.is_empty()).collect();
    let mut hay = s;
    for (i, p) in parts.iter().enumerate() {
        let first = i == 0;
        let last = i == parts.len() - 1;
        if first && !lead {
            match hay.strip_prefix(p) {
                Some(rest) => hay = rest,
                None => return false,
            }
        } else if last && !trail {
            return hay.ends_with(p);
        } else {
            match hay.find(p) {
                Some(ix) => hay = &hay[ix + p.len()..],
                None => return false,
            }
        }
    }
    true
}

/// `groups` is (name, raw target list) as stored on this agent.
pub fn resolve(raw: &str, me: &Me, groups: &[(String, String)]) -> Option<Hit> {
    let mut include: Vec<String> = Vec::new();
    let mut exclude: Vec<String> = Vec::new();
    let mut plain_all = false;
    for term in raw.split([',', ' ']).filter(|t| !t.is_empty()) {
        let (neg, t) = match term.strip_prefix('-') {
            Some(t) => (true, t),
            None => (false, term),
        };
        let mut expanded: Vec<String> = Vec::new();
        if let Some(g) = t.strip_prefix('@') {
            if let Some((_, list)) = groups.iter().find(|(n, _)| n == g) {
                expanded.extend(list.split([',', ' ']).map(|x| x.to_string()));
            }
        } else if t == "last" {
            if let Some((_, list)) = groups.iter().find(|(n, _)| n == "last") {
                expanded.extend(list.split([',', ' ']).map(|x| x.to_string()));
            }
        } else {
            expanded.push(t.to_string());
        }
        for e in expanded {
            if neg {
                exclude.push(e);
            } else {
                include.push(e);
            }
        }
    }
    if include.is_empty() {
        return None;
    }
    if include.iter().any(|t| t == "all!") {
        plain_all = false;
    } else if include.iter().any(|t| t == "all") {
        plain_all = true;
    }
    let matches = |t: &str| -> bool {
        if t == "all" || t == "all!" || t.eq_ignore_ascii_case(&me.node) {
            return true;
        }
        if !me.tag.is_empty() && t.eq_ignore_ascii_case(&me.tag) {
            return true;
        }
        t.contains('*') && (glob(t, &me.host) || glob(t, &me.tag))
    };
    if exclude.iter().any(|t| matches(t)) {
        return None;
    }
    let idx = include.iter().position(|t| matches(t))?;
    if include[idx] == "all" || include[idx] == "all!" {
        return Some(Hit {
            index: 0,
            total: 0,
            plain_all,
        });
    }
    Some(Hit {
        index: idx + 1,
        total: include.len(),
        plain_all,
    })
}
