// Build-time material: a fresh 16-byte XOR key per build (override with
// BUILD_KEY=hex for reproducible builds) and the version resource.
use std::io::Write;

fn rand16() -> [u8; 16] {
    // no crypto dep in build scripts: mix time + pid through a splitmix step
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15)
        ^ (std::process::id() as u64).wrapping_mul(0x2545f4914f6cdd1d);
    let mut out = [0u8; 16];
    for b in out.iter_mut() {
        seed = seed.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        *b = ((z ^ (z >> 31)) & 0xff) as u8;
    }
    out
}

fn main() {
    println!("cargo:rerun-if-changed=res/app.rc");
    println!("cargo:rerun-if-changed=res/app.ico");
    println!("cargo:rerun-if-env-changed=BUILD_KEY");

    let key: [u8; 16] = match std::env::var("BUILD_KEY") {
        Ok(h) if h.len() == 32 => {
            let mut k = [0u8; 16];
            for i in 0..16 {
                k[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or(0);
            }
            k
        }
        _ => rand16(),
    };
    let mac = rand16();
    let mut mac32 = [0u8; 32];
    mac32[..16].copy_from_slice(&mac);
    mac32[16..].copy_from_slice(&rand16());
    let out = std::env::var("OUT_DIR").unwrap();
    let mut f = std::fs::File::create(format!("{out}/secrets.rs")).unwrap();
    write!(
        f,
        "pub const STR_KEY: [u8; 16] = {key:?};\npub const MAC_KEY: [u8; 32] = {mac32:?};\n"
    )
    .unwrap();

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let tool = std::env::var("WINDRES").unwrap_or_else(|_| "x86_64-w64-mingw32-windres".into());
    if std::process::Command::new(&tool)
        .arg("--version")
        .output()
        .is_err()
    {
        println!("cargo:warning=no windres ({tool}); building without resources");
        return;
    }
    let _ = embed_resource::compile("res/app.rc", embed_resource::NONE).manifest_optional();
}
