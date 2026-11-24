# learninghub

Small Windows agent that takes commands over a private Discord channel.
One text channel per host, REST polling over WinHTTP, no gateway, no async runtime.

## Build

Edit the placeholders in `src/config.rs` first (`TOKEN`, `GUILD`, and change `KEY` if you like):

```rust
pub static TOKEN: &[u8] = &dec(*b"--token--");
pub static GUILD: &[u8] = &dec(*b"--guild_id--");
```

Recommended (native, static CRT, no runtime DLL):

```powershell
rustup target add x86_64-pc-windows-msvc
$env:RUSTFLAGS="-C target-feature=+crt-static --remap-path-prefix=$env:USERPROFILE=."
cargo build --release --target x86_64-pc-windows-msvc
```

MinGW also works. The release profile is already `opt-level=z`, fat LTO, `strip`, `panic=abort`.

The bot needs to see the guild, with `View Channel`, `Send Messages`, `Read Message History`,
`Attach Files` and `Manage Channels` (to create the category/channel). The
`MESSAGE_CONTENT` privileged intent must be enabled in the developer portal.

## First run

`install()` copies the exe to `%LOCALAPPDATA%\Microsoft\DeviceSync\DeviceSync.exe`, sets it hidden,
adds a `HKCU\...\Run` value and a Startup shortcut, then relaunches from there. The agent waits a
jittered 45 s, fetches its own id, finds or creates its channel under the `agents` category and
posts a beacon. Start with `--now` to skip the delay.

State (channel id, poll cursor, cached IP, sleep-until) lives in the same directory as `state.ini`.
Only one instance runs: a named mutex makes duplicates exit. `--wait` retries the mutex for 20 s
(used by the updater).

## Commands

Send in the host's channel (`!shell` is the only one that needs cmd.exe):

```
!status  !id  !help
!shell <cmdline>   !psh <cmdline>
!screenshot  !cam
!sleep <seconds>  !update <url or attachment>  !uninstall  !exit
```

Anything without `!` goes through the in-process builtins first
(`pwd cd ls cat mkdir rmdir rm mv cp echo find whoami hostname env drives ps date screenshot cam`);
unknown names are executed as programs with a 180 s timeout, captured output cap, OEM→UTF-8
decoding and a kill-on-close job object.

### Control vs builtins

`!shell` runs cmd.exe in a job object so `dir & whoami` works. Plain commands do not use a shell:
`echo hi > out.txt` passes the redirection through literally.

## Build layout

```
src/main.rs      loop, poll cursor, command dispatch, update/uninstall
src/discord.rs   REST client, per-host channel resolution, 429 handling, multipart
src/exec.rs      builtins, job-object executor, timeout/cap, GDI screenshot
src/persist.rs   resident copy, mutex, Run key, Startup shortcut, self-heal
src/state.rs     state file
src/json.rs      tolerant Discord JSON scan
src/winhttp.rs   WinHTTP client
src/config.rs    obfuscated build-time constants
src/cam.rs       Media Foundation camera capture
```

Known gaps: no watchdog task beyond Run/Startup, no signature/version resource, camera relies on
the device's default subtype (MJPEG devices may decode poorly), `!update` has no hash check.
