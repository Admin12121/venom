//! `--check`: validate the build configuration without installing anything.
//! Writes the report next to the state and prints it (GUI builds have no console).
use std::io::Write;

use crate::net;
use crate::os;

fn line(out: &mut String, ok: bool, what: &str) {
    out.push_str(&format!("{} {what}\n", if ok { "OK  " } else { "FAIL" }));
}

pub fn run() -> i32 {
    let mut out = String::new();
    let st = os::state::State::load();
    let token = st.get("token").unwrap_or_else(os::config::token);
    let guild = st.get("guild").unwrap_or_else(os::config::guild);
    let channel = st.get("chan").unwrap_or_else(os::config::channel);

    let token_ok = !token.is_empty() && token != "--token--";
    line(&mut out, token_ok, "token is set");
    let guild_ok = !guild.is_empty() && guild.chars().all(|c| c.is_ascii_digit());
    line(&mut out, guild_ok, &format!("guild id numeric ({guild})"));
    let chan_ok = !channel.is_empty() && channel.chars().all(|c| c.is_ascii_digit());
    line(
        &mut out,
        chan_ok,
        &format!("channel id numeric ({channel})"),
    );

    let client = net::discord::Client::new(token.clone());
    if token_ok {
        match client.call("GET", "/users/@me", None, 65536) {
            Some(r) if r.status == 200 => {
                let body = String::from_utf8_lossy(&r.body).into_owned();
                let name = crate::json::str_field(&body, "username").unwrap_or_default();
                line(&mut out, true, &format!("token accepted as {name}"));
            }
            Some(r) => line(
                &mut out,
                false,
                &format!("token rejected (HTTP {})", r.status),
            ),
            None => line(&mut out, false, "token check: no connection"),
        }
        if guild_ok {
            match client.call("GET", &format!("/guilds/{guild}"), None, 65536) {
                Some(r) if r.status == 200 => line(&mut out, true, "guild visible to the bot"),
                Some(r) => line(
                    &mut out,
                    false,
                    &format!("guild not visible (HTTP {})", r.status),
                ),
                None => line(&mut out, false, "guild check: no connection"),
            }
        }
        match net::gateway::probe() {
            Ok(()) => line(&mut out, true, "wss gateway handshake"),
            Err(e) => line(&mut out, false, &format!("wss gateway handshake: {e}")),
        }
        if chan_ok {
            match client.call("GET", &format!("/channels/{channel}"), None, 65536) {
                Some(r) if r.status == 200 => {
                    let body = String::from_utf8_lossy(&r.body).into_owned();
                    let n = crate::json::str_field(&body, "name").unwrap_or_default();
                    let perms = crate::json::str_field(&body, "permissions")
                        .and_then(|p| p.parse::<u64>().ok());
                    match perms {
                        Some(p) if p & 0x400 == 0 => {
                            line(&mut out, false, &format!("no view permission in #{n}"))
                        }
                        Some(p) if p & 0x800 == 0 => {
                            line(&mut out, false, &format!("no send permission in #{n}"))
                        }
                        _ => line(&mut out, true, &format!("channel reachable (#{n})")),
                    }
                }
                Some(r) => line(
                    &mut out,
                    false,
                    &format!("channel unreachable (HTTP {})", r.status),
                ),
                None => line(&mut out, false, "channel check: no connection"),
            }
        }
    }

    let dll = os::persist::module_path().with_file_name(format!("{}.dll", os::config::app()));
    line(
        &mut out,
        true,
        if os::persist::is_dll() {
            "running as DLL (rundll32 host)"
        } else if dll.exists() {
            "NovaSync.dll beside the exe: it will be installed as a DLL and run via rundll32"
        } else {
            "no NovaSync.dll beside the exe: the exe itself will be installed"
        },
    );
    let score = crate::app::util::sandbox_score();
    line(
        &mut out,
        true,
        &format!("sandbox score {score} (>=2 holds all traffic)"),
    );
    line(
        &mut out,
        true,
        "MESSAGE_CONTENT intent must be enabled in the developer portal",
    );
    line(
        &mut out,
        true,
        "commands are !-prefixed; /ls does not exist",
    );

    let log = os::state::state_dir().join("check.txt");
    let _ = std::fs::create_dir_all(os::state::state_dir());
    if let Ok(mut f) = std::fs::File::create(&log) {
        let _ = f.write_all(out.as_bytes());
    }
    print!("{out}");
    let bad = out.lines().any(|l| l.starts_with("FAIL"));
    if bad {
        1
    } else {
        0
    }
}
