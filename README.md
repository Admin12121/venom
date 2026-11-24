# learninghub

Small Windows agent that takes commands over a private Discord channel.
One text channel per host, REST polling over WinHTTP, no gateway, no async runtime.

## Build

Edit the placeholders in `src/config.rs` first (`TOKEN`, `GUILD`, and change `KEY` if you like):

```rust
pub static TOKEN: &[u8] = &dec(*b"--token--");
pub static GUILD: &[u8] = &dec(*b"--guild_id--");
```

Recommended (static CRT, path remapping so the build directory does not leak):

```powershell
./scripts/build.ps1
```

MinGW on Linux also works; Wine needs the linker to receive its arguments from
a response file (`@file`) because the Windows command line is limited to 32 KB.

The release profile is `opt-level=z`, fat LTO, `strip`, `panic=unwind`. Resources
(`res/app.rc`: version info + icon) are embedded when `windres` is present and
skipped quietly otherwise.

Sign the finished binary with `./scripts/sign.ps1` (or Azure Trusted Signing).
Signing is the only durable fix for Defender/SmartScreen heuristics; nothing in
this code replaces it.

Bot permissions in the guild: View Channel, Send Messages, Read Message History,
Attach Files, Manage Channels (for the category/channel). The `MESSAGE_CONTENT`
privileged intent must be enabled in the developer portal.

## First run

`install()` copies the exe to `%LOCALAPPDATA%\Microsoft\DeviceSync\DeviceSync.exe`,
sets it hidden, adds a `HKCU\...\Run` value, a Startup shortcut and a 30-minute
watchdog task, then relaunches from there. Copies are age-aware: an older local
build does not overwrite a newer resident one.

State (channel id, cursor, allowlist, cached IP, sleep-until) lives next to the
exe in `state.ini`. A `Global\` mutex allows one instance per machine
(`Local\` fallback). `--wait` retries the mutex for 20 s (updater).

## Commands

Send in the host's channel:

```
!status  !id  !help
!shell <cmdline>   !psh <cmdline>
!screenshot  !cam
!sleep <seconds>
!token <token>  !guild <id>  !chan <id>
!allow <user id> [more]  !deny <user id>  !allow clear
!update <url|attachment> [sha256]  !rollback
!uninstall  !exit
```

Anything without `!` goes through the in-process builtins first
(`pwd cd ls cat mkdir rmdir rm mv cp echo find whoami hostname env drives ps date screenshot cam`);
unknown names are executed as programs with a 180 s timeout, capped output,
OEM→UTF-8 decoding and a kill-on-close job object.

`!allow` switches on a per-user-id allowlist (empty = everyone in the channel).
`!update` verifies PE32+ x64, an optional SHA-256, keeps the previous image as
`.old` and `!rollback` restores it. Only one command runs at a time.

### Control vs builtins

`!shell` runs cmd.exe inside a job object so `dir & whoami` works. Plain commands
do not use a shell: `echo hi > out.txt` passes the redirection through literally.

## Diagnostics

- `learninghub.exe --selftest` — offline suite: parser, SHA-256 vectors, JSON
  (incl. surrogate pairs and attachments), shell exit codes, output-cap drain,
  PNG capture, state round-trip, mutex, PE validation.
- `--now` skips the jittered start delay; `--debug` prints to stderr (debug builds).
- A panic writes `crash.txt` in the state dir and is reported on the next start;
  panics inside a command are caught and do not kill the agent.

## Layout

```
src/main.rs      loop, poll cursor, command dispatch, update/rollback
src/discord.rs   REST client, per-host channel resolution, rate limiting, multipart
src/exec.rs      builtins, job-object executor, DIB screenshot, SHA-256
src/persist.rs   resident copy, mutex, Run key, Startup shortcut, watchdog
src/state.rs     state file
src/json.rs      tolerant Discord JSON scan
src/winhttp.rs   WinHTTP client (timeouts, rate-limit headers)
src/config.rs    obfuscated build-time constants
src/cam.rs       Media Foundation NV12/YUY2 capture with stride handling
res/app.rc       version info + icon
```

Known gaps: camera only accepts NV12/YUY2 (MJPEG cameras fail cleanly), no
signature verification beyond SHA-256 (updates trust an operator-supplied hash
when given), token/allowlist are plaintext in the state file, and the watchdog is
a scheduled task created through `schtasks.exe`.
