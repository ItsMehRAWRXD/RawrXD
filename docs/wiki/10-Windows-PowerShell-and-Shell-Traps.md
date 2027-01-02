# 10 — Windows, PowerShell & Shell Traps

A huge fraction of "mysterious test failures" in this repo over the last few days were **not bugs in `genesis.exe` at all** — they were Windows shell, PowerShell, pipe, and encoding traps eating commands or sending `^C` to the wrong process. Knowing these saves hours.

---

## 1. PowerShell vs `cmd.exe` — They Are Completely Different Languages

PowerShell (`.ps1`, prompt `PS F:\rawrxd>`) is a **modern object-pipeline shell**. `cmd.exe` is the **legacy DOS-compatible Windows command interpreter** (`.bat` scripts).

Mixing syntax from one inside the other causes bizarre errors.

| Feature | PowerShell | `cmd.exe` | Trap if mixed |
|---|---|---|---|
| Run a `.bat` or external program | `cmd.exe /d /c script.bat` or `& E:\path\script.bat` | `script.bat` | In `cmd`, `&` means **run two commands sequentially** (`cmd1 & cmd2` = run `cmd2` right after `cmd1`!), whereas in PowerShell `&` means **call/invoke** the following command (`& "C:\path with spaces\foo.exe"`)! Writing `cmd1 & cmd2` in PowerShell 7+ runs them sequentially (background `&` in old PowerShell 5.1 was job syntax / syntax error depending on version!). |
| Environment variable access | `$env:GENESIS_CONTEXT_TOKENS` | `%GENESIS_CONTEXT_TOKENS%` | In `cmd`, `$env:X` is literal text; in PowerShell `%X%` is parsed as **operators (`%` = modulo / ForEach-Object alias!)** — `%PATH%` in PowerShell causes weird parse errors! |
| Last command exit code | `$LASTEXITCODE` (native exe exit code) | `%ERRORLEVEL%` | In PowerShell, `$?` checks if the last cmdlet or native command succeeded, **but `$?` can be misleading after native commands in some versions — always check `$LASTEXITCODE` for `.exe` results**. |
| Line continuation character | Backtick `` ` `` at end of line (invisible trailing space after `` ` `` breaks it!) | `^` caret at end of line | Writing `\` (bash line continuation) in PowerShell does nothing — next line runs as a separate command! |
| Quotes inside quotes | Double `"` uses `` `" `` to escape, `'` single quotes are literal (no escaping inside `'...'`) | Only `"` groups; escaping `"` with `\"` inside quotes is unreliable in `cmd` — backslash-quote rules differ between `cmd` and C runtime argv parsing! | Multiline `python -c "..."` with nested double quotes in PowerShell often produces `>>` continuation prompts (PowerShell thinks your string quote never closed, so it prints `>>` waiting for more input and "poisons" the shell session!). **Never run multiline `python -c` with nested quotes in PowerShell — write a `.py` file and run `cmd.exe /d /c <python> script.py`.** |
| Output redirection `>` `>>` | Default encoding in older Windows PowerShell 5.1 is **UTF-16 LE with BOM** (`FF FE` bytes)! | Raw byte stream from program | If Python or `dumpbin` output redirected by PowerShell `>` is read by a script expecting UTF-8, it fails with NUL bytes everywhere (`T\0e\0s\0t\0`) or `UnicodeDecodeError`. Use `cmd.exe /d /c program.exe > out.txt` (raw bytes) or `Out-File -Encoding utf8`. |

---

## 2. Persistent Shared Terminal Sessions (`run_in_terminal` pitfalls)

In this environment, multiple terminal calls often share **one persistent PowerShell session** (or a small pool):

- If you send a command **while another command is still running in that same terminal**, your new command text can get buffered as **stdin** for the running program, or queued until it finishes — interleaving output and causing `^C` / `KeyboardInterrupt` to land on the wrong script!
- `kill_terminal` or pressing Ctrl+C on a terminal running `python script.py` sends `SIGINT` / Ctrl+C to the Python process — producing a traceback ending in `KeyboardInterrupt` (sometimes stuck on `stdout_thread.join(self._remaining_time(...))` inside Python's own subprocess timeout thread).
- **Rule that works reliably**: launch long background batches with **detached processes** or keep one foreground command per shell and poll its output **file** with `read_file` instead of sending anything to the shell.

---

## 3. Subprocess Pipe Deadlocks (Windows Handle Inheritance)

Explained earlier in page 04, here is the exact picture of what happens when `python` runs `genesis.exe` which spawns a helper process:

```
Python reader thread ──reads──> [ anonymous pipe ] <──writes── genesis.exe (stdout)
                                            ^
                                            │ (handle inherited by grandchild cmd.exe / cl.exe!)
                                            └────────────────── grandchild process still alive
```

- Python's `subprocess.run(..., capture_output=True, timeout=T)` sets a timeout on how long it **waits for the direct child to exit**. On timeout it kills `genesis.exe`.
- **However**, `stdout` was a pipe with an open write handle inside the grandchild process (`cl.exe`, `cmd.exe`, `python.exe` helper) that inherited handles. Because **at least one process still holds the write end open**, reading from the pipe **never returns End-Of-File (0 bytes)**.
- Python's background `stdout_thread` therefore blocks forever in `ReadFile` on the pipe, and `p.communicate()` hangs on `self.stdout_thread.join(...)` **indefinitely past its timeout**.
- **Solution**: pass an open **file object on disk** (`open("out.log", "wb")`) for `stdout` and `stderr` instead of `subprocess.PIPE`! File handles always reach their current length regardless of how many processes have them open, so reading the file later never blocks.

---

## 4. Special Windows Path and File System Traps

### `F:\rawrxd\kernel32.lib` vs Real Windows SDK `kernel32.lib`
Covered in page 03, repeated here because it's a **working-directory trap** rather than a code bug: `link.exe` searches current directory for `.lib` files before `LIB` paths. `F:\rawrxd\kernel32.lib` is a tiny 1,548-byte minimal import library for zero-CRT `genesis.exe` linking. Any CRT test executable linked from `F:\rawrxd` CWD that just writes `kernel32.lib` will link against that stub and get ~175 `__imp_` `LNK2019` errors. Fix: build from `E:\rawrxd_build_tmp` CWD (or pass absolute SDK `kernel32.lib` path).

### `WindowsApps\pwsh.exe` App Execution Alias (Reparse Point)
- `C:\Users\Garrett\AppData\Local\Microsoft\WindowsApps\pwsh.exe` (and `python.exe`!) are often **App Execution Alias reparse points** — tiny special filesystem placeholders that launch Store-installed apps.
- Calling `os.path.isfile(...)` on them returns **True**, `os.stat(...)` succeeds, **but calling `open(path, "rb")` fails with `OSError: [Errno 22] Invalid argument`** because you cannot read a reparse point like a normal file without resolving the real target binary!
- That's why hashing binaries/scripts for receipts must wrap `open` in `try/except OSError` (and resolve `os.path.realpath` or skip the alias), otherwise your hashing script crashes on `pwsh.exe` before running any tests.

### Paths with Spaces & Short (8.3 DOS) Paths
- Windows paths often contain spaces: `C:\Program Files (x86)\Microsoft Visual Studio\...`. In batch files always double-quote them: `call "C:\Program Files (x86)\...\vcvars64.bat"`.
- Old 8.3 short paths (`C:\PROGRA~2\...`) rely on the folder's internal DOS short-name index — you **cannot guess** `WINDOW~4` vs `WINDOW~3` or `1` for Windows Kits folder names (and short-name generation can even be disabled on NTFS volumes). Always use full paths quoted properly instead of guessing `PROGRA~2` short names.

### File Locking on Windows (`ERROR_SHARING_VIOLATION` / `LNK1104` / Access Denied)
- Unlike Linux, Windows **locks executable and DLL files while they are running**. You cannot overwrite `genesis.exe` on disk with `MoveFileExW` or linker output while a `genesis.exe` process from that path is still running — link fails with `LNK1104: cannot open file ...exe` or move fails with sharing violation.
- Before syncing product binaries, check `Get-Process genesis` / `Get-Process RawrXD-Win32IDE-Native` — close/kill running instances first.

### Encoding: ASCII, UTF-8, UTF-8 BOM, UTF-16 LE
- **ASCII**: 1 byte per character (0–127).
- **UTF-8**: variable length 1–4 bytes per character. Plain English text is valid ASCII = valid UTF-8 with **no BOM**.
- **UTF-8 with BOM**: starts with 3 bytes `EF BB BF` (`ï»¿` if viewed as Latin-1). Python `utf-8-sig` strips it; plain `utf-8` leaves `\ufeff` at start of string — which can break regex `^` anchors or `#include` first-line parsing!
- **UTF-16 LE**: 2 bytes per ASCII character (`H` = `48 00`), often starts with BOM `FF FE`. PowerShell 5.1 `>` redirection writes UTF-16 LE by default — file sizes look **double** what you expected, and Python `read_text(encoding="utf-8")` crashes or returns strings with NUL bytes.
- **Non-UTF-8 bytes in repo files**: `CMakeLists.txt` in this repo contains non-UTF-8 bytes in a comment — Python `read_text(encoding="utf-8")` throws `UnicodeDecodeError`. Always read it with `read_bytes().decode("utf-8", errors="replace")` or handle bytes directly (`read_bytes`/`write_bytes`).

### `ReadFile` vs `ReadConsole` & CRLF (`\r\n`) vs LF (`\n`)
- Windows text files conventionally end lines with **CRLF** (`0x0D 0x0A` = `\r\n`); Linux uses **LF** (`0x0A` = `\n`).
- In binary mode (`rb`), `\r` is preserved — so a line read as `"answer 42\r"` has an invisible trailing `\r`! Strip `.strip()` (strips whitespace including `\r\n`) on parsed lines from process output (`stdout.splitlines()` in Python handles both `\r\n` and `\n` cleanly — that's why `splitlines()` is safer than `split("\n")`!).

### DLL Search Order & `PATH` Isolation Test (`CTX013`)
- When an `.exe` starts, Windows searches for required `.dll` files in a specific order: application directory, System32, Windows directory, current directory, then directories listed in the `PATH` environment variable.
- Setting `env={"PATH": ""}` when launching `genesis.exe` tests whether it can run its context engine with **zero external helper tools findable via `PATH`** (no `python.exe`, no `ollama.exe` in PATH!). Windows API calls from `kernel32.dll` still work because `kernel32.dll` is loaded from `System32` by the OS loader regardless of user `PATH`.

---

## Structured entries

### `vcvars64.bat` (Visual Studio Developer Environment Script)
- **Aliases**: vcvars64, vcvars, Developer Command Prompt
- **Casual**: Sounds like a vitamin name ("Vita-verse 64"!).
- **Programming**: Batch file installed with Visual Studio BuildTools that sets environment variables (`PATH` to `cl.exe`, `link.exe`, `ml64.exe`, `dumpbin.exe`; `INCLUDE` to MSVC/Windows SDK headers; `LIB` to MSVC/Windows SDK `.lib` files) for the **current command window**. Without running `vcvars64.bat` (or launching from a Developer PowerShell), `cl` is not found (`'cl' is not recognized as an internal or external command`) or `INCLUDE`/`LIB` are unset causing thousands of missing header errors!
- **Note**: `vcvars64.bat` only sets environment for **its own process** (`cmd.exe`). If you run it in one terminal command and open a *new* terminal for your next command, those env vars are gone — always put `call "...vcvars64.bat"` inside the same `.bat` script that runs `cl`.

### `Start-Process` vs `&` vs `Start-Job` (PowerShell Background Execution)
- **Aliases**: Start-Process, Start-Job, background process, detached process
- **Casual**: Detached = emotionally distant; Background = wallpaper on your phone screen!
- **Programming**:
  - `Start-Process -FilePath python.exe -ArgumentList ... -PassThru`: launches a **separate OS process** (returns immediately with process object `.Id` PID). Does not block the PowerShell console. With `-RedirectStandardOutput file.log -RedirectStandardError err.log`, its output goes straight to disk.
  - `Start-Job { ... }`: runs inside a PowerShell background runspace/job — **dies when its parent PowerShell session exits**! If you start a `Start-Job` and the tool terminal closes, the job gets killed unexpectedly.
  - `& program.exe args` in PowerShell: runs synchronously (blocks PowerShell prompt until program exits).

### `taskkill` (`/F`, `/T`, `/IM`, `/PID`) vs `Stop-Process`
- **Aliases**: taskkill, Stop-Process, kill process
- **Casual**: Kill = murder in a crime movie — in computing it just means forcibly terminating a software process!
- **Programming**: Terminating a running process from outside (`TerminateProcess` Windows API under the hood):
  - `taskkill /F /PID 1234`: forcibly kill process with PID 1234 (`/F` = force).
  - `taskkill /F /T /PID 1234`: kill process **and its entire child process tree** (`/T` = tree)! Essential when a script spawned `cmd.exe` which spawned `cl.exe` or `python.exe` and you only kill the top parent leaving orphan grandchildren running.
  - `taskkill /F /IM genesis.exe`: kill **all** processes named `genesis.exe` (`/IM` = image name) — **be careful**: this kills every test session's `genesis.exe`, not just yours! Prefer `/PID` or `/T` with exact PIDs.
