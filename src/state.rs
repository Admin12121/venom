use std::collections::HashMap;
use std::path::PathBuf;

fn dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
    PathBuf::from(base)
        .join(crate::config::vendor())
        .join(crate::config::app())
}

fn file() -> PathBuf {
    dir().join("state.ini")
}

pub struct State {
    map: HashMap<String, String>,
}

impl State {
    pub fn load() -> State {
        let mut map = HashMap::new();
        if let Ok(s) = std::fs::read_to_string(file()) {
            for line in s.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    map.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
        }
        State { map }
    }
    pub fn get(&self, k: &str) -> Option<String> {
        self.map.get(k).filter(|v| !v.is_empty()).cloned()
    }
    pub fn set(&mut self, k: &str, v: &str) {
        self.map.insert(k.to_string(), v.to_string());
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
        let _ = std::fs::write(file(), out);
    }
}

pub fn state_dir() -> PathBuf {
    dir()
}
