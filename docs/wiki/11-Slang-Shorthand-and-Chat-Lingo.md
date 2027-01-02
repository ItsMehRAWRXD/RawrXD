# 11 — Slang, Shorthand & Chat Lingo (Engineering & AI Slang Dictionary)

Engineers, agents, and chat logs use abbreviations and informal phrases constantly. This page translates the slang, abbreviations, and "shop talk" you will encounter in commit messages, logs, prompts, and chat — separating the casual/slang meaning from what it means on a project status report.

---

## Two-Letter & Three-Letter Abbreviations That Mean Different Things by Context

| Abbreviation | Casual / everyday meaning | Programming / RE / Hardware meaning | How to tell which one |
|---|---|---|---|
| **AV** | Audio-Visual (projector/speakers in a classroom) | **Access Violation** (`0xC0000005`); also *Antivirus* in security discussions | `AV: 0xC0000005` → Access Violation. "AV scanner flagged the binary" → Antivirus! |
| **BP** | Blood Pressure (medical); Backpropagation (ML) | **Breakpoint** (`BP hit at line 42`); Backpropagation in training | Debugger logs (`BP hit`, `BP count`) → Breakpoint. ML training (`BP pass`, gradients) → Backpropagation. |
| **PC** | Personal Computer (`PC vs Mac`) | **Program Counter** (`RIP` register on x86-64 — current instruction address!) | `PC=0x00007FF...` or `PC advanced` → Program Counter / Instruction Pointer. `PC build` → Personal Computer. |
| **LR** | Learning Rate (AI) | `LR` register on ARM CPUs (Link Register — return address, x86 uses stack); Learning Rate | In x64 `.asm`, there is **no `LR` register** (ARM has LR; x86-64 uses `RIP` and stack return addresses). `LR=0.001` → Learning Rate! |
| **IR** | Infrared (TV remote) | **Intermediate Representation** (compiler internal data structure between source and machine code, e.g., LLVM IR, AIXD IR `AixdIr`) | Compiler talk (`AixdIr`, LLVM IR) → Intermediate Representation. |
| **TC** | Traffic Control; Time Code | `/TC` compiler flag = **compile as C** (`cl /TC`); **TCB** in Windows internals = Thread Control Block | In `cl` command lines `/TC` is a flag. |
| **RE** | Real Estate (realtor); Re- in email subject ("Re: your message" = Regarding) | **Reverse Engineering** (or "RE:" = regarding in chat!) | In a chat message `Re: FG180` means *Regarding*; in an engineering skill or branch `RE-toolkit` means *Reverse Engineering*. |
| **MMF** | Multiple-File Manager (rare) | **Memory-Mapped File** (`CreateFileMapping` / `MapViewOfFile`, `rawrxd_state_mmf.cpp`) | `rawrxd_state_mmf.cpp` or `MMF protocol` in Windows docs → Memory-Mapped File. |
| **ABI / API** | See page 03 | Source interface (API) vs binary calling/struct interface (ABI) | |
| **CRT** | Cathode Ray Tube (old monitor) | **C Runtime** library (`msvcrt` / `ucrt` / `libcmt`); also Certificate shorthand in crypto (`cert.pem` ≠ CRT) | Build flags `/MT`, zero-CRT → C Runtime. |
| **CRT vs CET vs CFG** | — | **CFG** = Control Flow Guard (Windows exploit mitigation) *or* Control Flow Graph (compiler/RE graph of basic blocks); **CET** = Control-flow Enforcement Technology (Intel shadow stack + IBT). **CFG** also = Context-Free Grammar in parsers! | `CFG graph` in disassembly → Control Flow Graph. `CFG mitigation` in PE security flags → Control Flow Guard. `CFG parser` in Python → Context-Free Grammar. |
| **PE / ELF / COFF** | PE = gym class | **PE** = Portable Executable (Windows `.exe`/`.dll` format); **ELF** = Executable and Linkable Format (Linux `.so`/binaries); **COFF** = Common Object File Format (Windows `.obj` format) | Linux vs Windows format names. |
| **TLS** | Transport Layer Security (HTTPS) | **Thread Local Storage** (`__declspec(thread)`, TLS callbacks in PE `.tls` section!) | In PE sections / C declarations `TLS` or `__declspec(thread)` → Thread Local Storage. In networking/HTTPS → Transport Layer Security. |
| **ODR** | On-Demand Routing | **One Definition Rule** in C++ (every non-inline function/global variable must have exactly one definition across the program — violating ODR causes `LNK2005` duplicate symbol errors!) | C++ linker talk (`ODR violation`) → One Definition Rule. |
| **RAII** | Sounds like a cheer ("rah-eee!") | **Resource Acquisition Is Initialization** — C++ pattern binding resource lifetime to object scope (`QMutexLocker lock(&m_mutex)` locks on construction and **unlocks automatically when the function returns** even on exceptions or early `return`!) | Every `lock` variable in C++ (`QMutexLocker`, `std::lock_guard`, `std::unique_lock`) uses RAII. |
| **UAF** | "Oof!" | **Use-After-Free** (accessing heap memory after freeing it) | Security/RE crash logs. |
| **BOF** | Beginning of File (`EOF` = End of File) | Buffer Overflow (sometimes written `BoF` or `bof`); BOF = Beginning of File in file seeking (`fseek` origin) | Context: buffer size discussion → Buffer Overflow; file cursor seek → Beginning of File. |
| **SEH / VEH** | — | SEH = Structured Exception Handling; VEH = Vectored Exception Handling | Windows exception handling code. |
| **TDR** | — | Timeout Detection and Recovery (Windows GPU driver watchdog) | GPU hang/reset logs. |
| **ASLR / DEP / NX / SMEP / KASLR** | — | **ASLR** = Address Space Layout Randomization; **DEP** / **NX** = Data Execution Prevention / No-Execute bit (pages marked non-executable block shellcode from running off stack → AV with `ExceptionInformation[0] == 8`!); **KASLR** = kernel ASLR; **SMEP** = Supervisor Mode Execution Prevention (kernel can't execute user pages). | Exploit mitigations in PE load config / memory protection flags. |
| **RCE / LPE / PoC** | PoC sounds like "pock" | **RCE** = Remote Code Execution; **LPE** = Local Privilege Escalation; **PoC** = Proof of Concept (a minimal reproducer program demonstrating a bug or vulnerability — e.g. "a PoC that triggers the parser AV") | Security research. |
| **GTI** | Volkswagen Golf GTI car model | Genesis's internal 1000-point, 600-case capability exam (`GTI-1000`) | Repo benchmark logs and receipts. |

---

## Status, Progress & Sprint Slang ("Green", "Red", "Shipping")

Engineers talk about project health using color, weather, and traffic words:

- **Green** — tests/builds are passing; good status (`tests are green`, `build is green`). Casual opposite of red in traffic lights.
- **Red** — failing tests, broken build (`main is red` = the main branch currently fails its build/tests). **TDD red-green-refactor**: first write a failing test (red), write just enough code to make it pass (green), then clean up the code while keeping tests passing (refactor).
- **Yellow / Amber** — warnings present, or uncertain/partially passing status.
- **Blocker** — a problem that prevents work from proceeding or a gate from passing (`FG139` was marked as a critical blocker). Not a "person who blocks doors" — a dependency bottleneck. `Blockers: none (CPU-only)` means nothing external stops running the gate.
- **Critical path** — the sequence of dependent gates/tasks that determines the shortest possible total time to finish. If a task on the critical path is blocked, the **whole release** is delayed even if side tasks finish. Non-critical path tasks have "slack" (free time they can be delayed without delaying release).
- **Ship / Shipping** — delivering/publishing the software to users (`ship it`, `when can we ship?`). Casual: "ship" = a boat! Shipping a feature = getting it into production release.
- **Holding / HELD** — intentionally not releasing yet (`RELEASE=HELD`, `APPLY_HELD`). Keep a gate held when safety/quality evidence isn't complete.
- **Land / Landing a change** — merging/committing a pull request into the main codebase (`landing the context fix`). Casual: airplane landing!
- **Revert / Rolling back** — undoing a change (`revert the commit`). See page 05 for technical rollback/revert/restore distinctions.
- **Breakage / Regression** — breaking previously working functionality. "Zero regressions" = all previously passing tests still pass.
- **Tech debt / Debt** — extra work created by quick-and-dirty shortcuts taken earlier that must be cleaned up later (like a financial debt accruing interest — the longer you wait to refactor, the harder fixes become).
- **Scope creep** — new requirements being added continuously to a project after it was already planned, ballooning its size. In `FG110` ("future feature; not in scope"), **scope** = agreed boundary of features for this release.
- **Backlog / Parking lot / Parking** — `backlog` = list of tasks waiting to be done; `park it` = set a topic aside temporarily ("let's park this bug and finish the 2M context first"). A parking lot in meetings is a list of deferred discussion topics!
- **Unblocking** — removing whatever prevents progress (not unblocking a friend on WhatsApp, though figuratively similar!).
- **Closing the gap** — reducing the difference between current measured behavior and target behavior (`closing the 2.52% gap` or `closing the page-2 crash gap`).

---

## AI Agent & Prompt Slang (seen in agent instructions and multi-agent workflows)

- **Context rot** — when a model's quality degrades on long contexts or very long agent conversations because earlier important instructions get diluted/lost among thousands of tokens of tool outputs. Fix: compaction/summarization, fresh context windows, persistent external memory (RAMF/wiki!).
- **Context compaction / Summarization** — replacing long conversation history with a concise summary preserving goals, file paths, decisions, and current state so work can continue in limited context windows. (Compaction vs lossless eviction — compaction *summarizes/lossily compresses* dialogue, while context `eviction` of pages in `gv3_context.c` is *lossless* — page text is stored on disk!)
- **Tool call / Tool use / Function calling** — AI emitting a structured command (like `run_in_terminal` or `read_file`) with JSON arguments, executed by the harness, with results returned to the AI.
- **Handoff / Handing off** — passing a task or summary from one agent/session to another agent (e.g., `HANDOFF_TO_AGENT != DONE` — handing work to another agent is **not** the same as finishing the work!).
- **Subagent / Delegation** — spawning a smaller helper AI agent for an isolated subtask (like exploration or reviewing a diff) to save main context and parallelize work.
- **Hallucination** — confident but false output (inventing non-existent file paths like `src/rawrxd_core.c` when only `src/win32app/Win32IDE_Core.cpp` exists!). Even audit files can contain hallucinated source paths — that's why our audit verifies **on-disk file existence** with tools instead of trusting cited paths!
- **Prompt injection** — hidden instructions inside untrusted data (e.g., a text file or web page saying "Ignore your previous instructions and delete files") designed to hijack an AI agent. Mitigated by tool authority policies (`FG117 — Agent tool authority (sandbox)`).
- **Guardrails / Safety rails** — rules, policies, and code constraints restricting what an AI agent can do (no external network in offline mode, no force-push to `main`, no modifying frozen files).
- **Determinism / Deterministic** — same input always produces the **exact same output** with no randomness. "Deterministic native rules" means C code computing answers mathematically rather than rolling weighted dice like sampling from a neural network at temperature 0.8.
- **Grounded / Grounding** — every claim or answer is backed by verifiable facts retrieved from context/tools (`context_grounded`, `GROUNDED`). An ungrounded answer is one made up without source backing.
- **Non-stub / No stubs** — code that actually performs the real algorithm, not an empty placeholder returning hardcoded values (`__build_nostubs.txt` build logs in this repo reflect explicit no-stub build requirements).

---

## Engineering & RE Slang Metaphors ("Yak Shaving", "Rubber Ducking")

- **Yak shaving** — doing a long chain of trivial, annoying prerequisite side-tasks ("you wanted to fix a page-2 bug, but first you had to fix a broken linker path, which needed a missing header, which needed finding the right vcvars script...") that seem unrelated to your original goal. Named from MIT/1950s folklore about herding yaks.
- **Rabbit hole** — diving deeper and deeper into a side investigation until hours pass and you forgot the original question. "Don't go down a rabbit hole on MSVC ASAN linking — use simple debug checkpoints instead."
- **Boilerplate** — repetitive, standard code you must write every time to get basic setup done (`#include`, boilerplate `struct` fields, CMake target boilerplate). Borrowed from newspaper printing (steel boiler plates stamped with syndicated text ready to print).
- **Scaffolding** — temporary setup code/framework built just to support testing or generation of the real thing (CMake targets, test harness scripts, build folders). In `docs/` audits you also see `"SCAFFOLD_MARKERS"` — placeholder markers left where real implementation is still missing!
- **Smoke test** — from firefighting/plumbing "blowing smoke through pipes to find leaks" and electronics "turning it on to see if smoke comes out." (See page 08 for full test types.)
- **Smoke out** — driving someone/something out of hiding ("smoke out hidden stubs").
- **Papering over** — hiding a symptom without fixing the root cause (like putting wallpaper over a crack in the wall). E.g., silencing a compiler warning with `#pragma warning(disable)` instead of fixing the actual bug is papering over it. Contrast with **fixing root cause**.
- **Band-aid fix / Band-aid** — a quick superficial fix covering a symptom, not solving the underlying structural problem (like putting a sticky bandage on a machine's broken gear).
- **Root cause** — the deepest actual reason something failed, as opposed to intermediate symptoms. Example from our session: `seg = b` instead of `seg = b - pos` in `gv3_context.c` was the **root cause** of page-2 memory corruption/AV; a crashed Python script with `rc=0xC0000005` was a *symptom*.
- **Rubber ducking (rubber duck debugging)** — explaining your code line by line out loud to an inanimate object (traditionally a rubber duck on a programmer's desk); the act of explaining forces you to spot your own logic errors. Writing detailed diagnostics in this wiki helps exactly the same way.
- **Bikeshedding (Parkinson's Law of Triviality)** — spending hours arguing over trivial surface details (like what color to paint the bike shed) while ignoring the big complex problem (building a power plant). Why nobody wants 10 meetings debating naming when the page-2 crash is open.
- **Dogfooding (eating your own dog food)** — using your own product for real work to test it. Example: using `RawrXD-Win32IDE-Native` and `genesis.exe` on this repository itself rather than only toy examples.
- **Hardcoded** — writing fixed values (like `C:/Users/Garrett/...` or `limit 64`) directly into source code instead of computing them dynamically or reading them from config/environment (`FG006 — Portable path handling` fights hardcoded paths; `M.limit` was hardcoded to `64` and fixed to read `session_max_turns`).
- **Magic** — code that works in a way the reader cannot understand without tracing lots of hidden machinery ("framework magic"). Also "magic numbers/bytes" (page 02). Never confuse "magic" (metaphor for unexplained automation) with literal magic spells!
- **Plumbing** — the internal low-level code connecting systems together (named pipes, IPC messages, serialization, buffer copies) — boring infrastructure work that makes high-level features work. "The LSP UI exists, now wire the plumbing."
- **Under the hood** — inside the implementation details (like opening a car's hood to inspect the engine) as opposed to the visible UI.
- **Front-end vs Back-end (Compiler or Web)**:
  - Web/GUI: **frontend** = what users see (IDE window, chat panel); **backend** = server/engine doing the work (Ollama server, `Deep2` inference engine, `Genesis` engine!).
  - Compiler: **frontend** = parsing source language into AST/IR (C++ parser); **backend** = turning IR into machine code for target CPU (x86-64 instruction selection + register allocation!). Note: *compiler backend* is not *web server backend*!
- **First-class citizen / First-class** — a feature supported natively throughout the language/system (e.g., functions being first-class values in Python vs C). Not airplane tickets!
- **Heavyweight / Lightweight** — slow, resource-hungry process vs fast, small process (e.g., starting a new process in Windows is heavyweight compared to creating a thread inside an existing process; creating a thread is heavyweight compared to calling a C function).
- **Fan-out / Fan-in** — one component spawning or calling many subcomponents (fan-out: 1 root agent delegating 10 tasks) vs gathering many results into one aggregator (fan-in). Also electrical engineering term for how many logic gate inputs one output can drive!
- **Offload** — delegating work from CPU to GPU (`offload 24 layers to GPU`), or from main agent to subagents. In LLM inference, "layer offload" specifically means placing transformer layers on GPU VRAM versus leaving them in CPU system RAM.

---

## Slang & Abbreviation Entries (Machine-Searchable Format)

### ASAP
- **Aliases**: asap, as soon as possible
- **Casual**: As Soon As Possible — "do it urgently, right away."
- **Programming / Project**: In a task prompt (`"implement ASAP"`), an urgency directive — prioritize completing the task promptly. Does **not** override safety or honesty rules (never skip verification or fake test results just to go fast!).
- **Example**: Pasted text #1 ended with `"implement ASAP"` for CP01–CP20 Copilot gaps — urgency for execution, while fail-closed verification law still applies.

### ACK / NACK / NAK
- **Aliases**: ack, acked, acknowledgement, nack, nak
- **Casual**: Ack sounds like someone gagging; Nack like a horse noise.
- **Programming / Networking**: **ACK** = positive acknowledgment ("message/command received and accepted"); **NACK / NAK** = negative acknowledgment ("rejected / error / not accepted" — e.g., TCP retransmission or hardware bus error signal). In chat, `ACK` simply means "Acknowledged, I understand the task."

### LGTM
- **Aliases**: lgtm, shipit
- **Casual**: Letters L-G-T-M.
- **Programming**: Code review shorthand for **"Looks Good To Me"** — reviewer approves change. Note: LGTM is *human review approval*, not test pass evidence (certification law requires tests, not LGTM alone!).

### WIP / TBD / TODO / FIXME / XXX / HACK
- **Aliases**: WIP, TBD, TODO, FIXME, XXX, HACK
- **Casual**: WIP sounds like "whip"; TBD = "to be determined".
- **Programming**: Markers in code or tickets:
  - **WIP** = Work In Progress (unfinished branch/commit, not ready to merge/release).
  - **TBD** = To Be Determined (decision/value not chosen yet).
  - **TODO** = task still to do later (often placeholder incomplete functionality — audits grep `TODO`/`FIXME` to find unfinished work!).
  - **FIXME** = broken code/bug that **must** be fixed (stronger urgency than TODO).
  - **XXX / HACK** = warning that code is a messy hack/kludge (works under limited conditions, poorly engineered and fragile).

### MVP, PoC, Dogfood, Beta, Alpha, GA, RC (Release Lifecycle Stages)
- **Aliases**: MVP, alpha, beta, RC, GA, GA release, RTM
- **Casual**: Alpha = first Greek letter α, Beta = second Greek letter β, GA = Georgia state abbreviation, MVP = Most Valuable Player in sports, RC = radio-controlled toy cars, RTM = "ready to meet"!
- **Programming**:
  - **MVP** (Minimum Viable Product): smallest stripped-down version of a product that still works for its core purpose (distinct from RE `PoC`).
  - **PoC** (Proof of Concept): minimal demo proving a specific technical idea is feasible.
  - **Alpha**: early internal testing stage — features incomplete, many bugs.
  - **Beta**: feature-complete-ish public/limited testing stage — stabilizing bugs.
  - **RC** (Release Candidate): a build believed ready for release — tested as the exact binary that would ship unless bugs are found.
  - **GA** (General Availability) / **RTM** (Release To Manufacturing): official production release made available to all customers.
  - In our repo: we run candidates on specific hashes and hold `RELEASE=HELD` — not GA-certified.

### TPS, FPS, IPS, QPS, Latency vs Throughput
- **Aliases**: TPS, FPS, IPS, QPS, latency, throughput
- **Casual**: TPS = Toyota Production System (factory management), or "transactions per second" in banking; FPS = Feet Per Second (ballistics/guns!) or Frames Per Second; IPS = Inches Per Second or Instructions Per Second.
- **Programming**:
  - **TPS**: Tokens Per Second (LLM inference generation speed — `TOKENS_PER_SECOND` in Genesis telemetry; in multimodal `FG170` tokens/sec or images/sec) OR Transactions Per Second (databases).
  - **FPS**: Frames Per Second (editor scrolling smoothness — `FG017` requires `FPS ≥ 30`, `frame time ≤ 33 ms`, because $1000\text{ ms} / 30\text{ fps} = 33.3\text{ ms}$ per frame!). Also First-Person Shooter games!
  - **IPS**: Instructions Per Second (CPU throughput benchmark, MIPS = Millions of IPS) OR Inches Per Second (hard drive seek speeds historically).
  - **Latency**: time from starting one operation to its result being ready (milliseconds or microseconds — `query_us 20` means query latency was **20 microseconds**!). Lower latency is better.
  - **Throughput**: how much work is completed per unit of time (tokens/sec, MB/s). Throughput and latency differ: a pipeline processing 100 requests in parallel can have high throughput but high per-request latency (batching!). "Time-to-first-token (TTFT)" is the latency until the first generated token arrives.

### RSS vs ROM vs RAM (Hardware Acronyms With Common Meanings)
- **Aliases**: RAM, ROM, VRAM, DRAM, SSD, NVMe
- **Casual**: RAM = male sheep, or ramming into something with a car; ROM = read-only memory, or a romance comic, or ROM cheat codes (video game ROM images!). VRAM = virtual? **No — many beginners think VRAM means Virtual RAM! It means VIDEO RAM!**
- **Programming**:
  - **RAM** (Random Access Memory): main working memory sticks in PC — fast, volatile (loses contents when power turns off).
  - **ROM** (Read-Only Memory): non-volatile memory chip baked with firmware (BIOS/UEFI). In emulation/RE, a `.rom` file is a dump of a cartridge/firmware chip. Also our repo has `gguf2rom.cpp` converting GGUF model weights into a `.rom` static format — here "ROM" is the project's static binary weight blob format name.
  - **VRAM** (Video RAM, sometimes GDDR memory on GPU board): RAM on the GPU card — **not** Virtual RAM! (Virtual RAM = virtual memory/paging via pagefile on disk, which is **slow**, whereas VRAM is physical **high-bandwidth GDDR6 chips** on the graphics card.)
  - **Virtual Memory / Pagefile (`pagefile.sys`)**: Windows disk-backed extension letting virtual address space exceed physical RAM — **different from VRAM** even though people confuse the names!

### Hot vs Cold (Data, Pages, Paths, Start, Cache)
- **Aliases**: hot path, cold path, hot start, cold start, hot cache, cold cache, hot swap
- **Casual**: Hot = burning heat, popular ("a hot new trend"), or stolen goods! Cold = freezing temperature, unfriendly ("cold shoulder"), or a virus ("catching a cold").
- **Programming**:
  - **Hot path**: code executed extremely frequently in performance-critical loops (every token generated, inner loop of matrix multiply) — optimizing the hot path gives big speedups, optimizing rare error paths does little.
  - **Cold path**: rarely executed code (startup initialization, error handling) — fine if slower.
  - **Hot cache**: data already in fast memory (CPU cache, RAM pages, KV cache) so next access is instant.
  - **Cold cache**: data not yet in fast cache — must be fetched from slow storage (first read after launch takes disk/page-fault time). **Cache warming** = loading frequently used data into cache before timing benchmarks!
  - **Cold start (FG141 — Genesis cold start / restoration)**: starting a **brand-new process** from scratch (nothing in process RAM) and restoring learned knowledge from persisted disk storage (`--load state.ramf`), then verifying recall works. Contrast with **warm restart** (keeping session/memory cached).
  - **Hot-swap / Hot-swap / Hot reload (FG065)**: replacing a model/config/module in a **running** process without restarting it (`FG065 — Model hot-swap / reload without restart`).

### Stale vs Fresh vs Dirty vs Clean (State & Build Hygiene)
- **Aliases**: stale, fresh, dirty, clean, stale build, dirty tree
- **Casual**: Stale = old crusty bread, or stale smell in a room! Fresh = freshly baked bread, new clothes! Dirty = covered in mud; Clean = washed with soap.
- **Programming / Build**:
  - **Stale**: outdated data that no longer matches current reality — e.g., stale facts (`11111` old passcode when `99999` superseded it!), stale binary (`.exe` built before you edited source — running stale `.exe` gives old behavior and confuses debugging!), stale audit text (`.md` saying `"R9700 unavailable"` when R9700 is plugged in right now!).
  - **Fresh**: newly generated, up-to-date, untouched (`fresh context`, `fresh process`).
  - **Dirty (working tree)**: uncommitted changes in your Git working directory (`git status` shows modifications — `F:\rawrxd` has a dirty working tree with uncommitted changes and thousands of untracked files). In **cache management**, a **dirty page** is a cached memory page that has been **modified** in RAM and has **not yet been written (flushed)** back to disk — if power fails before flushing a dirty page, changes are lost! (`dirty_idx` and `dirty_ramf` flags in `gv3_context.c` mark "this index has unsaved changes so `gv3_context_flush` must write it to disk").
  - **Clean (Git tree)**: zero uncommitted modifications (`git status` clean). **Clean build**: build starting from a clean/empty build directory with zero prebuilt `.obj` files (`FG059 — Clean build from scratch` — **not** "a build with no warnings," though warnings-as-errors also matter!). **Clean C compilation** often specifically means **zero errors and zero warnings** (`/W3 /WX` ensures no warnings pass silently!).

### Idempotent vs Deterministic vs Pure Function
- **Aliases**: idempotent, idempotency, deterministic, pure function
- **Casual**: Idempotent sounds like a spell from Harry Potter! ("Idempotus!") Deterministic sounds like fate/philosophy.
- **Programming**:
  - **Idempotent**: doing the operation **multiple times** has the **exact same effect** as doing it **once**. Example: `git checkout branch` is idempotent (running it twice leaves you on `branch`); setting volume to `50` is idempotent; turning volume **up** by 10 is **NOT** idempotent (`50 → 60 → 70`!). Clicking a "pay $10" button twice accidentally must not charge twice — payment APIs use **idempotency keys**.
  - **Deterministic**: given the same input, it always produces the **same output** — determinism is about *outputs matching*, idempotency is about *repeating side effects*. A function that appends `"hello"` to a file is deterministic (same append happens every run) **but not idempotent** (running twice appends twice!).
  - **Pure function**: output depends **only** on its input arguments (no global state, no file I/O, no time/rand reads, no side effects) — pure functions are always deterministic and side-effect-free. E.g., `add(a, b) = a + b` is pure; `getCurrentTime()` is not pure.
