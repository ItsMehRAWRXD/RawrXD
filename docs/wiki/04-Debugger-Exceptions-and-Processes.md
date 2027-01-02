# 04 — Debugger, Exceptions & Processes

If someone says *"the program crashed with an AV in a process at PC 0x10"* or *"watch expression is out of scope"*, here is every word unpacked.

Your debugger report from `source_debuggee.cpp` is a perfect anchor because it contains almost every core debugging term working correctly at once:
```
Exception: 0xC0000005
Operation: Write
Address:   0x10
Function:  crash
Source:    source_debuggee.cpp:42
```
And watch values:
```
x        -> 50
g_total  -> 5 (before stepping), 107 (after stepping)
pt.y * 2 -> 18
items    -> [10, 20, 30]
pt       -> {x=4, y=9}
ratio    -> 1.5
r        -> 113 (after function return)
absent_name -> Cannot evaluate
```

---

## 1. Reading Your Own Debugger Output Line by Line

- **`Exception: 0xC0000005`** — The CPU/OS raised an **Access Violation** (see below).
- **`Operation: Write`** — The instruction tried to **store/write** bytes into memory (not read them). Knowing Read vs Write matters: writing to a string literal in `.rdata` or to a code page `.text` fails even though reading it works fine!
- **`Address: 0x10`** — The memory address it tried to write to is `0x10` = **16 decimal**. Normal programs never own memory down at address 16 — this is near-NULL pointer arithmetic (`NULL + 16`, i.e., writing to a field at offset `16` of a struct pointer that was `NULL` — or in `crash` of `source_debuggee.cpp`, a deliberately written bad pointer to test exception reporting!).
- **`Function: crash` and `Source: source_debuggee.cpp:42`** — The debugger used symbol/debug info (PDB) to map the CPU's current instruction pointer (`RIP`) to a function name and exact source line number!
- **Why this is NOT a RawrXD crash**: A debugger **debuggee** is a *child test program* (`source_debuggee.cpp`) intentionally designed to trigger an AV inside a function named `crash` so we can verify the debugger catches it, reports registers/stack/memory, and does not lose control. The debugger host stays alive.

---

## 2. Why Watch Expressions Change with Scope (Your `x` and `absent_name` Results)

In C/C++:
- **Local variable** (`int x` declared inside a function): storage lives in that function's **stack frame**. Its **name** is only visible while the debugger's current frame context (PC) is inside that function (or a nested block where it is in scope).
- **Global variable** (`g_total` declared outside all functions): storage lives in the `.data`/`.bss` segment for the entire program lifetime, and its name is visible in **any** function scope.
- **Why `g_total` was `5` before stepping and `107` after**: stepping executed lines of code that modified `g_total` (e.g., adding `100` plus loop increments), and the debugger re-read its memory to update the watch! That proves the debugger is reading **live process memory**, not static text.
- **Why `pt.y * 2 == 18` when `pt` is `{x=4, y=9}`**: the debugger parsed the watch **expression**, resolved the struct member `pt.y` (`9`), multiplied by `2` in the debugger's expression evaluator (`9 * 2 = 18`), and returned `18` without executing any code inside the target process (for simple arithmetic — function calls in watches are more complex).
- **Why `absent_name` says "Cannot evaluate"**: no variable named `absent_name` exists in the current scope or global symbol table — a correct **negative test** (proving the debugger doesn't invent fake numbers!).

---

## Structured entries

### Debugger vs Debuggee
- **Aliases**: debugger host, debugee, target process
- **Casual**: Both sound like people at a bug-hunting event.
- **Programming**: **Debugger** = the tool that pauses, inspects, and controls another program (`Win32IDE_Debugger.cpp`, `source_debug_test.exe`). **Debuggee** = the program being debugged (`source_debuggee.exe`).
- **Example**: `source_debug_test.exe breakpoints <path_to_debuggee> <path_to_source>` is a test executable that drives the debugger on a child debuggee process.

### Breakpoint (BP) — Software (`0xCC`) vs Hardware vs Conditional
- **Aliases**: BP, source breakpoint, soft breakpoint, int3, hardware breakpoint, conditional breakpoint
- **Casual**: A break point is where a pencil tip snapped or a sports game break point.
- **Programming**: A marker telling the debugger to pause target execution when code reaches a specific location (file + line number, function entry, or memory address).
- **RE**:
  - **Software breakpoint (`INT3`, opcode `0xCC`)**: debugger **writes byte `0xCC` over the first byte of the target instruction** in memory! When CPU executes `0xCC`, it raises exception `EXCEPTION_BREAKPOINT` (`0x80000003`) to the debugger, which catches it, restores the original byte, rewinds `RIP` by 1, and notifies the user. That is why you cannot patch over a breakpoint without accounting for `0xCC`!
  - **Hardware breakpoint (DR0–DR3)**: uses CPU debug registers `DR0`–`DR3` (addresses) and `DR7` (settings) — no code bytes modified, limited to **4 addresses at once**, can also watch **memory reads/writes** (**data breakpoints**) or execution.
  - **Conditional breakpoint**: breakpoint with a boolean expression evaluated on every hit (e.g. "break only when `i == 500`"); only stops if condition is true.
- **Example**: `FG094 — Breakpoints set/hit` acceptance test checks that setting a BP at line 42 stops execution at line 42 (`source_debug_breakpoints` CTest passed!). `BP hit counting` counts how many times execution stopped at a given breakpoint.

### Stepping: Step Over, Step Into, Step Out, Run to Cursor, Continue
- **Aliases**: step over, step into, step out, F10, F11, Shift+F11, F5 (continue), single-step
- **Casual**: Taking a single step like walking one footstep.
- **Programming**: Controlling execution instruction-by-instruction or line-by-line:
  - **Step Over (F10)**: execute the whole current line/function call and stop on the *next* line in the *same* function.
  - **Step Into (F11)**: if the line calls a function, follow execution **inside** that function and stop at its first line.
  - **Step Out (Shift+F11)**: run until the current function returns (`RET`) and stop back in its caller.
  - **Continue / Go (F5)**: resume running normally until the next breakpoint, exception, or process exit.
- **RE**: On x86 CPUs, single-stepping is implemented via the **Trap Flag (`TF`, bit 8 of `RFLAGS`)**: CPU raises `EXCEPTION_SINGLE_STEP` (`0x80000004`) after **one instruction** executes, and the debugger clears `TF` once stopped. `Step Over` over a multi-instruction function call is done by placing a temporary breakpoint on the return address and running (`Go`) until hit!
- **Example**: FG096 (`source_debug_stepping`) tests `StepOver`, `StepInto`, `StepOut` PC values (`source_debug_stepping` passed in our mapped CTest run).

### Watch vs Watchpoint (Watch Expression vs Data Breakpoint)
- **Aliases**: watch window, watch expression, local watch, data watchpoint
- **Casual**: Watch = timepiece on your wrist, or watching TV.
- **Programming**: A **watch** (or watch expression) is an expression evaluated by the debugger to display its current value (`x`, `g_total`, `pt.y * 2`, `items[2]`). A **watchpoint** (hardware data breakpoint) is different — it **pauses execution** when a specific memory address is read or written!
- **Example**: Your debugger report lists *"Watch expression evaluation"*, *"Watch scope resolution"*, *"Watch clearing"* (removing expressions from the watch list) — all referring to inspecting values, not stopping on memory writes.

### Locals, Autos, Globals, Immediate Window
- **Aliases**: locals window, locals inspection
- **Casual**: "Locals" in a pub means the regular customers who live nearby.
- **Programming**: **Locals** = variables declared inside the current function (`x`, `pt`, `ratio` in `main` or `crash`). **Globals** = variables with file or program-wide lifetime (`g_total`). **Autos** = variables near the current source line that the debugger guesses are relevant.

### Stack Frame vs Call Stack (Call Stack View)
- **Aliases**: frame, frame pointer, `RBP`, stack trace, backtrace
- **Casual**: A picture frame around a painting; a stack of plates.
- **Programming**: Each active function call has one **stack frame** on the call stack holding its local variables, saved registers, and return address. The **call stack** is the ordered list of all stack frames from innermost current function down to `main`/`WinMain`.
- **Example**: When `crash` calls a function which triggers the AV at `source_debuggee.cpp:42`, a **symbolized call stack** shows function names (`crash`, caller function, `main`) plus line numbers instead of bare hex addresses — FG097 (`source_debug_stack`) and FG099 (`source_debug_exceptions`) test this exact thing.

### Registers View & x64 Registers Cheat Sheet
- **Aliases**: general-purpose registers (GPRs), RIP, RSP, RBP
- **Casual**: Register = official record book.
- **Programming / RE**: Special storage slots inside the CPU itself (not in RAM — 100× faster than RAM). Key registers:
  - `RIP` (Instruction Pointer): **address of the next instruction to execute**. If you know `RIP` and module base, you know *where* code stopped (`RIP - Base = RVA`).
  - `RSP` (Stack Pointer): address of the **top** of the call stack.
  - `RBP` (Base Pointer): traditionally used to anchor a stack frame (often omitted on optimized x64 builds using `FPO` — frame pointer omission — where stack walking relies on `.pdata` unwind tables instead).
  - `RAX`: accumulator / function return value register.
  - `RCX, RDX, R8, R9`: first 4 integer function arguments on Windows x64.
- **Example**: When a breakpoint hits, seeing `RCX = 50` right after a function took `x` as its first parameter confirms the ABI argument passing matches your expectation.

### Memory View & Unreadable Memory Handling
- **Aliases**: memory window, hex dump, `ReadProcessMemory`, unreadable memory
- **Casual**: Memory = what you remember from childhood!
- **Programming**: Inspecting raw bytes at a memory address in the target process (`0x48 0x89 0x5C ...` in hex, or characters/numbers interpreted from those bytes). **Unreadable memory** = pages not committed or marked `PAGE_NOACCESS` — trying to read them via `ReadProcessMemory` fails cleanly with an error instead of crashing the *debugger*!
- **Example**: FG095 (`source_debug_memory`) explicitly tests both positive (read known address → expected bytes) and negative (read invalid address → error, **no debugger crash**).

### Exception Handling & SEH (Structured Exception Handling) vs C++ Exceptions
- **Aliases**: SEH, `__try`/`__except`, `EXCEPTION_POINTERS`, vectored exception handler (VEH), unhandled exception
- **Casual**: Exception = "an exception to the rule" (making an excuse for something not following normal rules).
- **Programming**: On Windows, **SEH** handles *hardware/OS-level* faults (access violations, integer divide by zero, breakpoints, single-step) and C++ runtime exceptions (MSVC C++ `throw` is implemented on top of Windows SEH using special C++ exception codes like `0xE06D7363`!). **Structured** refers to `__try { ... } __except (filter) { ... }` blocks compiled into `.pdata` unwind tables on x64. **VEH** (Vectored Exception Handlers, e.g. Genesis `ds001_veh.asm` and `"VEH diagnostics propagate faults"` in `GENESIS_RECEIPTS.json`) are callbacks registered in a global list invoked *before* normal `__try` frame handlers run.
- **RE**: First-chance exception = exception *first* reported to the attached debugger before the debuggee's own exception handlers get a chance to handle it. Many programs handle first-chance exceptions internally and keep running fine (e.g., C++ `throw` caught by `try/catch`, or a custom fault handler). Second-chance exception (unhandled exception) = nobody handled it → debugger breaks, or without a debugger Windows terminates the process (and may write a crash dump).
- **Example**: Seeing `"Exception: 0xC0000005 ... Unhandled exception reporting ... Process exit-code reporting"` in your debugger report is the **debuggee** hitting an unhandled AV so we verify the debugger reports it faithfully!

### Access Violation (`0xC0000005` / `AV` / `segfault`) — What All the Codes Mean
- **Aliases**: AV, access violation, segmentation fault, SIGSEGV (Linux/POSIX), status code `0xC0000005`
- **Casual**: "AV" in school means Audio-Visual club/projector; `segfault` sounds like a "segment fault" in a highway.
- **Programming / RE**: CPU raised a memory protection fault because an instruction accessed a virtual address that is either unmapped, marked `PAGE_NOACCESS`, marked read-only while the instruction tried to **write**, or marked non-executable (`NX` / `DEP`) while the instruction tried to **execute**.
- **How to decode `0xC0000005` parameters**: Windows records an `EXCEPTION_RECORD` with `ExceptionInformation`:
  - `ExceptionInformation[0]` = type of access: **`0` = Read**, **`1` = Write**, **`8` = Execute** (DEP violation — jumping into data/stack!).
  - `ExceptionInformation[1]` = the **faulting virtual address**.
- **Why C/POSIX calls it `SIGSEGV` and exit code `139`**: On Linux, an access violation delivers signal `SIGSEGV` (signal 11) and a shell reports exit status `128 + 11 = 139` (or `139` with signal status). On Windows, process exit code becomes the **exception code itself**: unsigned **`0xC0000005` = `3,221,225,477`** in decimal! If your Python `subprocess` sees `returncode == -1073741819`, that's just Python interpreting the 32-bit exit code as a **signed** integer (`0xC0000005 - 0x100000000 = -1073741819`)!
- **Example**: Earlier we saw `rc=3221225477` when `genesis` crashed on page 2 — `3221225477 = 0xC0000005` = Access Violation, not a custom Genesis error code. Similarly `rc=3221225781` is `0xC0000135` (DLL not found), and `0xC00000FD` (`-1073741571`) is **stack overflow**.

### Null-Pointer Dereference vs Wild Pointer vs Use-After-Free
- **Aliases**: null deref, wild pointer, UAF
- **Casual**: "Wild" pointer sounds like an untamed animal; UAF sounds like "ooh-fah".
- **Programming**: Three classic ways a pointer causes an AV:
  1. **Null pointer dereference**: pointer value is `0` (`NULL`) or small offset (`0x10`) → address near `0` unmapped.
  2. **Wild pointer**: uninitialized or corrupted pointer holding garbage like `0xFFFFFFFFFFFFFFFF` or random stack leftovers.
  3. **Use-after-free (UAF)** / **use-after-return**: pointer points to heap memory already freed (`gv_free` → `VirtualFree` unmaps pages → touching it AVs at a completely plausible-looking address!).
- **Example**: An AV at `Address: 0x10` is almost always null+offset; an AV at `Address: 0xFFFFFFFFFFFFFFFF` (or `0xCDCDCDCD` debug fill!) is an uninitialized or dangling pointer. MSVC debug builds fill uninitialized stack memory with **`0xCC`** and freed heap with **`0xDD`**, so `0xCCCCCCCC` in a register means "you used an uninitialized local variable in a Debug build!"

### Process vs Thread vs Fiber vs Module
- **Aliases**: process, thread, LWP, fiber, module
- **Casual**: Process = a series of steps to get something done (e.g., "the application process"). Thread = a strand of cotton thread for sewing.
- **Programming**:
  - **Process**: an isolated running instance of a program with its own private virtual address space (memory), handle table, loaded modules (`.exe`/`.dll`s), and environment variables.
  - **Thread**: an execution path inside a process with its own `RIP`, registers, and stack. Multiple threads in the **same process share the same memory and handles** — great for speed, dangerous without locks (race conditions!).
  - **Module**: one loaded executable image (`.exe` or `.dll`) inside a process.
  - **Fiber**: ultra-lightweight user-mode thread scheduled manually by your own code (`CreateFiber`), not by the OS scheduler.
- **Example**: In our `FG158` concurrency test, **8 threads** inside one process opened handles to the same RAMF file and competed — testing thread safety and cross-process safety via the same named mutex.

### Process ID (PID) vs Thread ID (TID) vs Exit Code vs Return Code (`rc`)
- **Aliases**: PID, TID, exit code, exit status, returncode, `rc`
- **Casual**: PID sounds like "pidly" (tiny); exit code sounds like an exit sign with a keypad.
- **Programming**:
  - **PID**: integer identifier Windows assigns to a running process (`GetCurrentProcessId()`). Different every time you launch the program.
  - **Exit code**: the 32-bit integer a process hands back when it terminates (`return 0` from `main` → exit code `0`). **Convention on Windows and POSIX**: **`0` means success**; **nonzero means failure or a special condition** — *unless the program explicitly documents another convention!*
  - **Special exit code `77` in CTest**: CTest has a convention `SKIP_RETURN_CODE 77` — if a test program exits with code `77`, CTest marks it **SKIPPED** instead of PASSED or FAILED! That's why `deep2_persistent_kv_smoke` returning `77` (because `RAWRXD_PERSISTENT_KV_MODEL` wasn't set) showed up as **Skipped**, and passing a real model path made it run and pass instead of skip!
- **Example**: Exit code `3221225477` (`0xC0000005`) is not an ordinary return statement — Windows set the process exit code to the unhandled exception code because the process crashed.

### Handle Count vs Working Set (RSS) vs Committed Memory vs Pagefile
- **Aliases**: RSS, Working Set, Peak Working Set, Pagefile Usage, Committed bytes, Virtual memory
- **Casual**: Working set sounds like tools in a mechanic's toolbox; RSS sounds like news feeds (RSS feeds!).
- **Programming / Windows metrics**:
  - **Working Set (WS)** / **RSS** (Resident Set Size — Linux term used for the same idea): physical RAM currently allocated to hold pages of this process in RAM right now.
  - **Peak Working Set**: highest Working Set value reached during the process's lifetime so far (`PeakWorkingSetSize` from `GetProcessMemoryInfo`). Note: Windows only updates some peak counters on kernel query points or memory manager events, so sampling matters.
  - **Committed memory / Pagefile Usage**: total virtual memory pages backed by commit charge (RAM or pagefile). In our logs you saw `PEAK_WORKING_SET_BYTES=75,361,280` (~72 MiB in RAM) and `PEAK_COMMITTED_BYTES=217,661,440` (~207 MiB committed virtual memory) — completely normal, different measures!
  - **Handle count**: number of open kernel object handles (`Process Explorer` / `GetProcessHandleCount`) — tracks open files, mutexes, threads, processes, registry keys.
- **Example**: FG064 checks **RSS < 2 GB** while loading a huge model via memory mapping (proving the whole file wasn't read into RAM), while FG009 checks handle count and RSS stay within **5% of baseline** after 100 cycles.

### Hang vs Freeze vs Deadlock vs Livelock vs Starvation
- **Aliases**: hang, UI freeze, deadlock, livelock, lock contention, spin hang
- **Casual**: Hang = hanging clothes on a line or a person hanging out with friends! Freeze = turning liquid into ice. Deadlock = lock that can't turn.
- **Programming**:
  - **Hang / Freeze (UI hang)**: the program stops responding (UI message loop stops processing window messages — Windows title bar shows *"(Not Responding)"*).
  - **Deadlock**: two or more threads each hold a lock and wait forever for a lock held by the other (Thread A holds lock 1, wants lock 2; Thread B holds lock 2, wants lock 1). Neither can ever proceed — permanent!
  - **Livelock**: threads keep changing state and doing busy work (retrying, stepping back) but make **zero forward progress** — like two people politely stepping left then right in a hallway blocking each other endlessly.
  - **Starvation**: a thread waits forever for CPU time or a lock because other threads always cut in line (not blocked by logic, just never scheduled/given the lock).
  - **Lock contention**: multiple threads frequently waiting on the same lock — slows things down without a full deadlock.
- **Example**: Earlier in our session, scripts appeared to "hang" on turn 1,024 — it turned out to be a **pipeline deadlock between Python `subprocess` pipe buffers and grandchild handles** (and shared terminal `^C`), not a deadlock in Genesis's mutexes: re-running the exact same script alone finished in ~2 seconds! Distinguishing *tooling pipe hang* from *application deadlock* saved huge debugging time.

### Timeout & Polling
- **Aliases**: timeout, deadline, polling
- **Casual**: Timeout = taking a break in a sports game ("calling timeout"); Polling = going to vote in an election!
- **Programming**: A **timeout** is a maximum time limit you allow a blocking operation (like `subprocess.run(..., timeout=60)` or `WaitForSingleObject(mutex, 60000)`) before giving up and treating it as failed. **Polling** means repeatedly checking a condition in a loop (like checking `pr.poll() is None` every 50 ms) instead of blocking on a notification event.
- **RE / Python subprocess trap**: `subprocess.run(..., capture_output=True, timeout=T)` uses **anonymous pipes** for stdout/stderr and reader threads to drain them. On timeout, Python kills only the direct child — if that child spawned **grandchild** processes that inherited the stdout pipe handle, those grandchildren keep the pipe open. Python's reader thread then blocks forever waiting for end-of-file, so `communicate()` hangs *past* its own timeout during thread `join()`! **Fix**: redirect child output to **files on disk** (inherited file handles don't block EOF on reader threads) and kill the **entire process tree** (`taskkill /F /T /PID <pid>`) on timeout.

### Mutex, Critical Section, Named Mutex, Abandoned Mutex
- **Aliases**: mutex (`CreateMutexW`, `WaitForSingleObject`, `ReleaseMutex`), critical section, named mutex, cross-process mutex
- **Casual**: "Mutual exclusion" abbreviated — mutually exclusive choices.
- **Programming**: A **mutex** is a kernel object enforcing that at most one thread/process owns it at any instant. Whoever wants to enter calls `WaitForSingleObject(hMutex, timeout)` (or `INFINITE`); when done, **that same thread** must call `ReleaseMutex(hMutex)`. A **named mutex** (`Global\RawrXD.RAMF.<hash>`) has a string name visible across the whole Windows session — so **two completely separate `.exe` processes** can lock the exact same mutex! An unnamed mutex works only within one process.
- **Critical section** (`CRITICAL_SECTION`, `InitializeCriticalSection`) is a lightweight lock usable **only within a single process** (much faster because uncontended case needs no kernel transition).
- **Abandoned mutex**: a process owning a mutex exits/crashes **without** calling `ReleaseMutex`. Windows wakes waiting threads with return code **`WAIT_ABANDONED` (`0x80`)** instead of `WAIT_OBJECT_0` (`0`) — warning you "you own it now, but whoever had it died and may have left shared state half-updated!"
- **Example**: `gv3_ramf.c` explicitly checks `return r == WAIT_OBJECT_0 || r == WAIT_ABANDONED;` with the comment *"An abandoned mutex is safe: the file is only ever replaced atomically."* That is a textbook Windows kernel-safety pattern!

### Atomic Operation & Atomic Swap
- **Aliases**: atomic, atomic operation, atomic rename, atomic swap, `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)`
- **Casual**: Atomic = related to atoms or nuclear power ("atomic bomb").
- **Programming**: An **atomic** operation is one that happens **indivisibly** — observers see either *none* of it or *all* of it, never a half-finished state. (Atomos in Greek = "uncuttable / indivisible"!). In concurrency, atomic variables/operations (`std::atomic<int>`) guarantee lock-free indivisible read-modify-writes. In file writes, **atomic replace** writes the new file to a **temporary file** (`foo.ramftmp`), flushes it to disk, and then calls `MoveFileExW(tmp, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` — Windows guarantees readers of `target` see either the complete old file or the complete new file, **never an empty half-written file**!
- **Example**: `RAMF` uses `gv_replace` (temp + `MoveFileExW`) for master and `.bak` so a power loss mid-write cannot leave a half-written corrupt master file — old version stays intact on disk.

### Crash Dump / Minidump (`.dmp`) vs Core Dump
- **Aliases**: minidump, crash dump, `.dmp`, `.mdmp`, core dump
- **Casual**: Dump = throwing garbage into a landfill, or taking a nap ("in the dumps").
- **Programming**: Snapshot of a process's memory, loaded modules, thread stacks, registers, and exception record captured **at the moment of a crash**, written to disk so a developer can open it later in WinDbg/Visual Studio and see the exact call stack and variables at crash time. A **minidump** (`MiniDumpWriteDump` from `Dbghelp.dll`) contains selected slices (stacks, registers, handles, optionally memory) rather than every byte of RAM.
- **Example**: `FG004 — Crash handling and minidump capture` acceptance test requires a readable `.dmp` + `.txt` context written by an unhandled exception filter (`SetUnhandledExceptionFilter`) on deliberate AV. Notice in `GENESIS_RECEIPTS.json` SG002 checks: `"VEH diagnostics propagate faults"` — Genesis uses VEH handlers to record diagnostic context when a fault occurs.

### Watchdog & Sentinel (Process Watchdog vs Hardware Watchdog)
- **Aliases**: watchdog timer, watchdog service, sentinel
- **Casual**: A watchdog is a dog that guards a house and barks at intruders; a sentinel is a human guard standing watch.
- **Programming**: A supervisor component that monitors a process/thread heartbeat — if the process stops responding, hangs, or dies, the watchdog detects it and restarts it, logs evidence, or triggers a safe recovery.
- **Example**: `sentinel_watchdog.cpp`, `watchdog_service.cpp` (FG004, FG009, FG131) watch for crashes, unhandled exceptions, or UI hangs.

### Flight Recorder (Software Flight Recorder / Trace Buffer)
- **Aliases**: flight recorder, black box, ring trace buffer
- **Casual**: Airplane flight recorder — the famous orange "black box" recovered after a plane crash to see what happened in the last few minutes!
- **Programming**: A fixed-size in-memory circular log recording recent program events/operations (allocations, locks, commands, state transitions). When a crash occurs, the most recent N events are written to disk (`_flight.jsonl` in our `src/win32app/` folder is a real example!) — giving you the "last actions before the crash" without slowing down normal execution with full file logging.
- **Example**: `flight_recorder_smoke_test` is mapped to FG004 (crash minidump/capture) and FG136 (failure evidence capture) in `build_fg180_ledger.py` — and it passed in our CTest runs!

### Attach vs Detach vs Launch under Debugger
- **Aliases**: attach to process, detach from process, launch debuggee
- **Casual**: Attach = clip two papers together; Detach = unclip them.
- **Programming**: **Launch under debugger** = start a fresh process with `DEBUG_PROCESS` creation flag so the debugger controls it from instruction 0. **Attach** = take over debugging an **already running** process (via `DebugActiveProcess(pid)`). **Detach** = let an attached debuggee keep running freely without terminating it (`DebugActiveProcessStop(pid)`).
- **Note from your debugger report**: it correctly listed **"Remaining advanced debugger capabilities requiring evidence include ... attach/detach, conditional breakpoints, data breakpoints..."** — an honest, accurate boundary between what is already demonstrated (26/26 features!) and what has not yet been proven.

### Address Sanitizer (ASAN), Memory Leak Detector & Page Heap
- **Aliases**: ASAN, `/fsanitize=address`, page heap, Application Verifier
- **Casual**: Sanitizer = hand sanitizer gel; Page heap = heap of pages on a desk.
- **Programming**: Runtime instrumentation built into compiled code that checks every memory read/write for buffer overflows, use-after-free, and stack-use-after-return, immediately aborting with a detailed report naming the exact line and stack trace.
- **Example**: MSVC supports `/fsanitize=address`, but it requires linking its runtime (`LIBVCASAN.lib`) plus CRT libraries and `kernel32.lib`. Mixing it with zero-CRT `gv3_rt` / `F:\rawrxd\kernel32.lib` stub caused 130 unresolved `__imp_*` link errors in our earlier attempts. Using normal debug builds + targeted diagnostic logs (`fprintf` checkpoints, `SetUnhandledExceptionFilter` printing faulting RIP) found the `seg = b` vs `b - pos` bug without needing ASAN.

### `SetUnhandledExceptionFilter` vs SEH vs Signal Handlers
- **Aliases**: `SetUnhandledExceptionFilter`, `UnhandledExceptionFilter`, top-level SEH filter
- **Casual**: An exception filter is like a coffee filter for exceptions — deciding which pass through and which get caught.
- **Programming**: A last-resort Windows callback function you register to catch an exception **only if** no `__try/__except` block in the program handled it. It receives `EXCEPTION_POINTERS` (containing `ContextRecord` with CPU registers `Rip`, `Rsp` and `ExceptionRecord` with `ExceptionCode` and `ExceptionAddress`), so you can write a minidump and print the exact faulting instruction before process exit!
- **Example**: Our recommended debugging method for the page-2 AV was `SetUnhandledExceptionFilter` printing `ep->ExceptionRecord->ExceptionCode` and `ExceptionAddress - GetModuleHandle(NULL)` — computes the **exact RVA** in `gv3_context.c` that faulted!
