#!/bin/sh
# Smallest release artifacts: panic=abort drops the per-command catch_unwind
# (a panicking command then takes the host down instead of reporting), and
# optional UPX adds a decompression stub. Default release keeps unwind.
set -eu
TARGET=${TARGET:-x86_64-pc-windows-gnu}
RUSTFLAGS="-C panic=abort" cargo build --release --target "$TARGET"
for f in target/$TARGET/release/learninghub.exe target/$TARGET/release/NovaSync.dll; do
    [ -f "$f" ] || continue
    if command -v upx >/dev/null 2>&1; then
        cp "$f" "$f.upx"
        upx -q -9 "$f.upx" || true
        printf '%s: %s -> %s bytes (upx)\n' "$(basename "$f")" "$(wc -c <"$f")" "$(wc -c <"$f.upx")"
    else
        printf '%s: %s bytes\n' "$(basename "$f")" "$(wc -c <"$f")"
    fi
done
