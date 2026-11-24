fn main() {
    println!("cargo:rerun-if-changed=res/app.rc");
    println!("cargo:rerun-if-changed=res/app.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Skip quietly when no resource compiler is available.
    let tool = std::env::var("WINDRES").unwrap_or_else(|_| "x86_64-w64-mingw32-windres".into());
    if std::process::Command::new(&tool).arg("--version").output().is_err() {
        println!("cargo:warning=no windres for {tool}; building without resources");
        return;
    }
    let _ = embed_resource::compile("res/app.rc", embed_resource::NONE).manifest_optional();
}
