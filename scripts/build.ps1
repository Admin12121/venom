# Hardened release build. Edit src/config.rs (TOKEN, GUILD, KEY) first.
# Requires the MSVC toolchain; MinGW also works (see README).
$ErrorActionPreference = "Stop"
$env:RUSTFLAGS = "-C target-feature=+crt-static --remap-path-prefix=$env:USERPROFILE=."
rustup target add x86_64-pc-windows-msvc
cargo build --release --target x86_64-pc-windows-msvc
Write-Host "built: target/x86_64-pc-windows-msvc/release/learninghub.exe"
