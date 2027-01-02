# 01 — Why Words Collide (and the Biggest Offenders Explained Slowly)

This page explains *why* technical words collide with casual words and with each other, and walks through the most dangerous collisions in plain stories before you use the alphabetical pages.

---

## Why computer people keep reusing ordinary words

In the 1950s–1980s, programmers needed names for new ideas. Instead of inventing brand-new sounds, they borrowed words from:

- **Office work & government**: *file*, *folder*, *record*, *field*, *table*, *register*, *ledger*, *manifest*, *receipt*, *audit*, *commit*, *transaction*, *archive*, *index*, *queue*.
- **Law & diplomacy**: *authority*, *policy*, *contract*, *promise*, *guarantee*, *grant*, *revoke*, *lease*, *scope*, *jurisdiction* (namespace!).
- **Buildings & construction**: *framework*, *scaffold*, *bridge*, *port*, *socket*, *stack*, *heap*, *gate*, *barrier*, *fence*, *pipeline*, *stub*.
- **Everyday physical actions**: *hook*, *patch*, *fork*, *branch*, *tree*, *push*, *pull*, *merge*, *rebase*, *cherry-pick*, *stash*, *tag*, *freeze*, *pin*, *lock*, *release*.
- **Military & aviation**: *kernel*, *shell*, *driver*, *target*, *payload*, *trampoline*, *thunk*, *beacon*, *sentinel*, *watchdog*, *flight recorder*, *black box*.

Then a second wave happened: **reverse engineers** borrowed words from *hardware and electrical engineering* (*bus*, *line*, *flip-flop*, *gate*, *wire*, *probe*, *breakpoint*, *trace*), and **AI researchers** borrowed words from *neuroscience and statistics* (*neuron*, *weight*, *bias*, *activation*, *temperature*, *perplexity*, *attention*, *expert*, *teacher*, *student*).

Result: **one English word ends up with 3–5 technical meanings plus a casual meaning.**

---

## The 12 collisions that cause the most misunderstandings

### 1. "Gate" — a logic circuit, a checkpoint test, or a project milestone?

In everyday life, a gate is a metal door in a fence. In digital hardware, a logic gate is an AND/OR/NOT circuit. In this repository's `acceptance/FG_180_ACCEPTANCE_GATES.md`, **a gate is a named acceptance requirement** (`FG001` through `FG180`) with positive tests, negative tests, and required evidence.

If someone says *"Gate FG151 passed"*, they do **not** mean an electronic transistor switched. They mean an acceptance criterion was checked. And notice the project's rule: passing a *test mapped to a gate* does not automatically mean the *whole gate* is certified — some tests map to many gates at once.

### 2. "Context" — conversation history, CPU registers, or an IDE object?

In casual speech, context is "the background of what we were talking about." In LLM talk, **context** or **context window** is the sequence of tokens a model can attend to (for example `GENESIS_CONTEXT_TOKENS=2000000`). In CPU/OS programming, a **context switch** saves CPU registers (`CONTEXT` struct in Win32) when the OS switches threads. In Windows GUI frameworks and C#/.NET/C++, a `Context` class is just a bag of pointers passed around so functions don't need global variables.

In our native Genesis context work, `gv3_context.c` stores **tokens**, **pages**, and **facts** on disk and RAM. It does **not** allocate a neural model's KV cache (`KV_CACHE_ALLOCATED_BYTES=0`). Calling something "context" tells you almost nothing until you check *what data structure is behind it*.

### 3. "Token" — casino chip, API password, or chunk of text?

- Casual/security: a token is a credential (bearer token, auth token) proving you are allowed to do something.
- NLP / LLM: a token is a small unit of text assigned an integer ID from a vocabulary (subword, word piece, punctuation mark). In `gv3_context.c`, a native token is an alphanumeric run (`cis_idch`), which is a **different tokenization rule** than a neural model's BPE tokenizer.
- Compilers: a lexical token is a keyword, identifier, operator, or literal returned by the lexer/parser (`T_IDENT`, `T_PLUS`).

So `2,073,007` context tokens in `gv3_context.c` is **not** the same token count a Qwen or Llama tokenizer would produce on the same file.

### 4. "Expert" — a smart human, a sub-neural-network, or a database row?

- Casual: a human specialist (a surgeon, a chess master).
- MoE (Mixture of Experts) AI models: an "expert" is just one small feed-forward neural network out of many inside a layer. It has no consciousness and no certificate — it is a matrix multiply.
- `RAMF_ExpertRegister` / HexMag `HX_EXPERT`: a **registered compute provider** (a struct with a function table, a capability bitmask, and metadata). One expert might run a GPU math kernel, another a symbolic logic rule.

### 5. "Kernel" — corn, operating system core, GPU function, or math filter?

- OS kernel: `ntoskrnl.exe` (Windows core) — the privileged ring-0 program managing memory, scheduling, drivers.
- Compute kernel: a single function that runs in parallel on a GPU (or a CPU SIMD inner loop like `quant_dot`).
- Image processing kernel: a tiny 3×3 convolution matrix.
- Release/compile kernel: an optional external library's inner math routine (`q4_k` kernel).

When `gv3_mind.c` or `Deep2` says "kernel," check if it is talking about Windows system calls, a Vulkan compute shader, or a C quantization loop.

### 6. "Commit" — marriage, Git, RAMF, or virtual memory?

- Casual: commitment.
- Git: saving a snapshot of tracked files with a parent hash and message (`git commit`).
- RAMF: making staged in-memory writes permanent and atomically visible (`RAMF_Commit`), plus appending hash-chained audit records.
- Windows memory (`MEM_COMMIT`): telling Windows to back a range of virtual address space with real RAM or pagefile pages so touching it won't fault.

### 7. "Page" — paper page, 4 KB RAM page, or context chunk?

- Memory page: a fixed-size block of virtual memory managed by the CPU's MMU (typically **4,096 bytes = 4 KiB** on x64 Windows). When you see `PAGE_SIZE` or "page-aligned," this is the meaning.
- Context page in `gv3_context.c`: a **4,096-token chunk of document text** saved to `pages\p_0000001.txt`. It can be ~27,000 bytes on disk — nothing to do with a 4 KB MMU page!
- GUI page: a tab or screen in a settings dialog.

### 8. "Pass" — succeed on a test, or one loop over code?

In `100% tests passed`, *pass* is the opposite of *fail*. In "the compiler runs multiple passes over the AST" or "pass 1 / pass 2 of the assembler" or "two-pass tokenizer," *pass* means **one complete sweep** over data. MASM itself is famously a multi-pass assembler: pass 1 collects label addresses, later passes emit machine code with resolved offsets.

### 9. "Driver" — who drives a car, OS driver, test driver, or compiler driver?

- Device driver: `.sys` kernel software talking to hardware (AMD GPU driver).
- Test driver (`drv.c`): a small `main()` program written to call a function under test and verify results.
- Compiler driver (`cl.exe`): a frontend program that invokes the preprocessor, compiler proper, assembler, and linker in the right order with flags.

### 10. "Freeze" — hang, or lock the bytes so nobody touches them?

- "The UI froze" = a hang (message loop stopped pumping messages).
- "Keep the frozen baseline `genesis.exe` untouched (`782D6800...`)" = **immutable reference artifact**. Its bytes must not change so old measurements remain honest.

These two meanings are opposites in emotional tone: a UI freeze is bad; a frozen golden binary is *good* (reproducibility).

### 11. "Fault" — your fault (a bug), or a normal CPU event (page fault)?

A **page fault** happens every time a running program touches memory that the OS hasn't mapped in RAM yet. The CPU raises an exception, the OS quietly loads the page from disk (or zero-fills fresh RAM), and the instruction continues. Page faults are **normal and constant** — millions happen in healthy programs.

An **access violation** (`0xC0000005`) is a *different* exception: you tried to touch memory you are **never** allowed to touch (null pointer, read-only page for writing, unmapped garbage address). Windows tries to recover from page faults; it terminates or breaks into the debugger on an unhandled access violation.

### 12. "Flag" — command-line switch, boolean variable, CPU register bits, or bitmask?

`--persistent` (CLI flag) tells `genesis` to persist context. `p->flushed` (C flag) is a 1-bit boolean field. `RFLAGS` (CPU flags) is a 64-bit register where bit 0 is Carry, bit 2 is Parity, bit 9 is Interrupt Enable, bit 10 is Direction (DF, which `std`/`cld` toggle — string instructions copy forward or backward!). A **capability flag** in `RamfExpert.caps` is one bit inside a bitmask. When a log says `flags=2`, always ask: *which flags field?*

---

## Structured entries for collision and clarity terms

### Context (overview)
- **Aliases**: ctx, session context, context window, thread context, `CONTEXT` struct
- **Casual**: The background or circumstances surrounding an event or statement ("out of context").
- **Programming**: Either (a) the data/history fed into a model or session, (b) a `struct` holding state for a request/task, or (c) in Win32, the saved CPU register set (`CONTEXT`) during a context switch.
- **Example**: `GENESIS_CONTEXT_TOKENS=2000000` (max logical context budget) vs Win32 `GetThreadContext(hThread, &ctx)` (saves `RIP`, `RSP`, `RAX`...).
- **See also**: Token, KV Cache, Context Page, Context Switch

### Token (overview)
- **Aliases**: tok, token ID, lexer token, auth token
- **Casual**: A metal or plastic coin substitute used for arcade games or parking meters.
- **Programming**: Unit emitted by a lexer (keyword, identifier, number) OR a text fragment mapped to an integer ID by a tokenizer.
- **RE**: Security token: Windows access token (`TokenUser`, `TOKEN_PRIVILEGES`) attached to a process/thread listing its user SID, groups, and privileges (`SeDebugPrivilege`!). Completely unrelated to AI tokens.
- **Example**: `genesis` has AI/context tokens (words/numbers) AND runs with Windows security tokens; a reverse engineer using `OpenProcessToken` is inspecting privileges, not vocabulary.

### Gate (overview)
- **Aliases**: FG gate, acceptance gate, logic gate
- **Casual**: A hinged barrier in a fence or wall.
- **Programming**: Either a digital logic gate (AND, OR, XOR, NAND) in hardware synthesis, or a named project acceptance requirement (`FG001`–`FG180`).
- **Example**: `FG151 — RAMF transactional write` is a project acceptance gate. In an `.asm` discussion of transistor logic, a gate is a logic gate.

### Expert (overview)
- **Aliases**: MoE expert, HX expert, RAMF expert
- **Casual**: A person with deep knowledge or skill in a particular area.
- **Programming**: A specialized component/module selected by a router (Mixture-of-Experts neural subnet, or a registered compute provider in RAMF/HexMag).
- **Example**: `RamfExpert { id=101, kind=1, caps=0x05, name="neural_q4" }` — a struct describing a compute provider that can be found by capability bitmask lookup.

### Kernel (overview)
- **Aliases**: kernel mode, compute kernel, math kernel, OS kernel
- **Casual**: The inner softer part of a nut or seed, or the edible center of corn on the cob.
- **Programming**: (a) Privileged core of an OS running in Ring 0; (b) small parallel math function run on GPU/SIMD; (c) small convolution matrix in image processing.
- **Example**: Windows kernel (`ntoskrnl.exe`) is why ring-0 drivers can crash the whole machine (BSOD), while a Vulkan compute kernel (`quant_dot.spv`) runs in user-mode GPU compute queues.

### Commit (overview)
- **Aliases**: commit hash, git commit, RAMF commit, MEM_COMMIT
- **Casual**: To pledge or dedicate yourself to a course of action (or commit a crime).
- **Programming**: Either a Git repository snapshot record, a RAMF transaction publish operation, or `MEM_COMMIT` allocation of physical backing pages in Windows virtual memory.
- **Example**: `git commit` creates a 40-hex commit ID; `RAMF_Commit(s, &v)` increments `v` (version counter); `VirtualAlloc(..., MEM_COMMIT)` backs pages with RAM/pagefile.

### Index (overview)
- **Aliases**: idx, array index, git index, inverted index, database index
- **Casual**: The alphabetical list of topics at the back of a book telling you which page each topic is on.
- **Programming**: (a) Integer position in an array (`arr[i]`); (b) Git's staging area file (`.git/index`) listing files queued for the next commit; (c) data structure mapping words/tokens to locations for fast search (inverted index in `CompactPosting`).
- **Example**: `token_to_id_` + `postings_` in `CompactPosting.cpp` is a search index; `.git/index` is what `git add` writes to before `git commit`.

### Release (overview)
- **Aliases**: release build, ReleaseMutex, release version
- **Casual**: Letting something or someone go free, or a new record/movie coming out.
- **Programming**: (a) Release build (`-C Release`, optimizations on, fewer debug checks) vs Debug build; (b) releasing a resource lock/handle (`ReleaseMutex`, `ReleaseSRWLockExclusive`); (c) software release version (e.g. v3.0); (d) release governance flag (`RELEASE=HELD`).
- **Example**: `RELEASE=HELD` means the product release decision is on hold (not published/certified). `ReleaseMutex(hMutex)` means unlocking a mutex so another thread can use it — calling `ReleaseMutex` when you do NOT own the mutex fails and can cause bugs!

### Cache (overview)
- **Aliases**: CPU cache, KV cache, CMake cache, browser cache, page cache
- **Casual**: A hidden stash of valuable things (like buried treasure).
- **Programming**: A small, fast storage layer holding copies of data whose originals live somewhere slower, used to avoid re-fetching or recomputing.
- **Example**: CPU L1/L2/L3 cache (hardware), KV cache (attention keys/values for already-processed tokens in transformer decoding), `CMakeCache.txt` (stores configuration choices like `CMAKE_BUILD_TYPE` — deleting it forces full CMake reconfiguration!).

### Lock (overview)
- **Aliases**: mutex, spinlock, file lock, pinned lock, deadlock
- **Casual**: A metal device on a door opened with a key.
- **Programming**: Synchronization primitive ensuring only one thread (or process, for named mutexes) enters a protected critical section at a time; or an OS-enforced restriction on modifying an open file.
- **Example**: `RAMF` uses a Windows named mutex `Global\RawrXD.RAMF.<sha256>` so two processes cannot overwrite the same store at the same time.

### Port (overview)
- **Aliases**: TCP port, serial port, I/O port, USB port
- **Casual**: A harbor where ships dock.
- **Programming**: Either (a) a 16-bit network endpoint number (0–65535, e.g. `11434` for Ollama, `8000` for local HTTP backend), (b) a hardware I/O port accessed via `in`/`out` instructions in kernel drivers (rare on modern x64), or (c) porting software to a new OS/architecture ("port this to ARM64").
- **Example**: `127.0.0.1:11434` — `127.0.0.1` is the loopback IP address, `11434` is the TCP port. "Port 8000 was not running" in a test note means no process was listening on TCP port 8000.

### Bridge (overview)
- **Aliases**: bridge pattern, software bridge, bridging
- **Casual**: A structure built over a river or road so people can cross.
- **Programming**: Adapter/glue module connecting two subsystems that use different interfaces or languages (for example C++ IDE calling a C or MASM engine).
- **Example**: `Win32IDE_AgenticBridge.cpp` or `V280Bridge_Impl.cpp` connect IDE UI actions to underlying engine functions.

### Shell (overview)
- **Aliases**: command shell, shell code, outer shell
- **Casual**: The hard outer covering of a crab, egg, or nut; or a seashell on the beach.
- **Programming**: Command-line interpreter program (`cmd.exe`, PowerShell, bash) that reads typed commands and launches programs. Conversely, **shellcode** in reverse engineering means raw position-independent machine-code bytes injected into memory — originally named because early exploits spawned a `/bin/sh` shell!
- **RE**: Shellcode: small byte payload executed after hijacking control flow. Shellcode does not need a `.exe` file on disk; it runs directly at its memory address.
- **Example**: `cmd.exe /d /c script.bat` runs a Windows command shell. In `docs/subsystems/Batch40_ExploitDevelopment.md`, "shellcode" refers to raw exploit payload bytes.

### Driver (overview)
- **Aliases**: device driver, test driver, compiler driver
- **Casual**: A person who operates a car or truck.
- **Programming**: (a) Kernel `.sys` module controlling hardware; (b) small test program `main()` that runs tests on a function; (c) compiler driver executable (`cl.exe`, `clang.exe`) that orchestrates compilation and linking.
- **Example**: `drv.c` in `FG145` is a **test driver** checking `add(3,4)==7`, not a hardware device driver!

### Target (overview)
- **Aliases**: build target, debug target, target arch, target token
- **Casual**: Something you aim an arrow or bullet at (like a bullseye).
- **Programming**: (a) CMake build target (`RawrXD-Win32IDE-Native`, `genesis`, `CompactPostingTest`); (b) process being debugged by a debugger; (c) target platform/architecture (`x64`, `arm64`).
- **Example**: `cmake --build build --target genesis` builds the CMake target named `genesis`, not a military target.

### Switch (overview)
- **Aliases**: switch statement, command switch, network switch
- **Casual**: The thing on a wall you flick to turn a light on or off.
- **Programming**: (a) C `switch (x) { case 1: ... }` control statement (often compiled by MASM/MSVC into a jump table!); (b) compiler/CLI switch (`/O2`, `/W3`, `-R`); (c) network hardware switch moving Ethernet frames.
- **Example**: MSVC compiles dense `switch` statements into a jump table (array of code addresses indexed by `x`), which reverse engineers look for when analyzing `.text` + `.rdata`.

### Flag (overview)
- **Aliases**: flags, CLI flag, feature flag, RFLAGS, bit flag
- **Casual**: A piece of colored cloth attached to a pole as a symbol or signal.
- **Programming**: (a) Boolean on/off variable; (b) command-line option (`--ask`, `/O2`); (c) CPU `RFLAGS` register bits (`CF`, `ZF`, `SF`, `OF`, `DF`, `IF`); (d) one bit in a bitmask representing a capability.
- **Example**: `je label` in x86 assembly ("jump if equal") is shorthand for `JZ label` — it checks the **Zero Flag (`ZF`)** in `RFLAGS`!

### Index vs Pointer vs Offset
- **Aliases**: index, pointer, offset, RVA
- **Casual**: An index is a book index, a pointer is a person pointing a finger, an offset is "offsetting" a cost.
- **Programming**: Pointer = memory address variable (e.g. `char *p`); Offset = relative distance in bytes from a base address (e.g. `p[12]` has offset 12 from `p`); Index = integer position in elements (`arr[3]` is element 3, which is `3 * sizeof(elem)` bytes offset from `arr`).
- **Example**: If `sizeof(CxFact) == 48` bytes, then `c->facts[2]` (index 2) is at **byte offset `2 * 48 = 96`** from `c->facts` (pointer). Confusing element index with byte offset is a classic source of memory bugs!

### Fault (overview)
- **Aliases**: page fault, access fault, fault handler
- **Casual**: A mistake or defect — "it was my fault."
- **Programming**: A CPU exception raised by an instruction accessing memory. Page faults (`0xC0000005` is access violation, actual x86 page fault vector is interrupt `#14`, `#PF`) are often handled transparently by the OS (demand paging); unhandled access faults terminate or debug-break the process.
- **Example**: Opening an 8 GB GGUF with memory-mapping (`mmap`) and only touching 2 GB causes millions of minor page faults — that is the OS doing its job loading pages on demand (FG064!), not a crash.

### Scope (overview)
- **Aliases**: variable scope, session scope, scope isolation, in scope / out of scope
- **Casual**: The extent or range of an activity or subject ("that's out of scope for this meeting").
- **Programming**: The region of code where a variable name refers to a particular variable (function scope, block scope `{ ... }`, global scope, struct/class member scope). In testing/forensics, **scope isolation** also means limiting work to specific folders or rules.
- **Example**: In the user's debugger report: `"Watch expressions also correctly become unavailable when execution enters a different function scope."` The variable `x` local to function A still exists in memory on the stack, but its *name* `x` is not resolvable while RIP is inside function B — and then becomes resolvable again when returning to A!

### Lifetime vs Scope
- **Aliases**: storage duration, lifetime, lexical scope
- **Casual**: Lifetime = how long a person lives; Scope = how far you can see.
- **Programming**: **Scope** = where a *name* is visible in source code. **Lifetime** = how long the *memory storage* for that variable is actually alive and valid. A local variable's lifetime ends when its function returns even if you have a pointer to its address — using that pointer afterwards is a **use-after-return / dangling pointer** bug!
- **Example**: `int *bad(void) { int x = 5; return &x; }` — `x`'s name is scoped to `bad`, its lifetime ends at `return`, and dereferencing the returned pointer is undefined behavior.

### Model (overview)
- **Aliases**: model weights, GGUF model, data model, threat model
- **Casual**: A fashion model, a scale toy model airplane, or a role model.
- **Programming**: (a) AI model: a collection of learned numerical tensors (weights) plus architecture metadata; (b) data model: the structured shape of application data; (c) threat model: a structured description of who might attack a system and how.
- **Example**: `F:\rawrxd\models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf` is an AI model file (668.8 MB), not a `.exe` and not a small test `model.gguf` fixture (many of the `*.gguf` in the repo root are tiny synthetic test fixtures of only a few hundred bytes!).

### Weight (overview)
- **Aliases**: weights, model weights, edge weight, WEIGHTS_MODIFIED
- **Casual**: How heavy something is (kilograms or pounds), or lifting weights at a gym.
- **Programming**: In neural networks, a learned floating-point parameter in a weight matrix; in graphs, a numeric cost assigned to an edge (`A -> B` has weight 5 in a shortest-path planner).
- **Example**: GTI `plan` category ("route ulxz mion unlv" with weight `11`) uses graph **edge weights** — it has nothing to do with neural network **model weights**! And `WEIGHTS_MODIFIED=0` means no neural network tensors were edited or retrained.

### Teacher and Student (AI training vs classroom)
- **Aliases**: teacher model, student model, distillation
- **Casual**: A teacher is a person who instructs students in school.
- **Programming**: Teacher–student distillation is when a small model (student) learns to imitate outputs of a larger model (teacher). In Genesis, flags like `TEACHER_REQUIRED_AT_RUNTIME 0` mean the runtime does not need an external LLM ("teacher") to answer — rules/kernels were distilled or learned offline/online into native structures.
- **Example**: `latent <name> obs ...` reconstructed a formula and C function with `TEACHER_REQUIRED_AT_RUNTIME=0` — meaning at query time no external teacher model was called.

### Oracle (overview)
- **Aliases**: test oracle, reference oracle, ground-truth oracle
- **Casual**: An ancient Greek priest or prophet believed to speak with divine knowledge about the future (or Oracle Corporation, the database company).
- **Programming**: A trusted reference source of correct answers used to check another program's output — for example running Python's own `exec()` on generated Python code, or comparing Deep2 logits against NumPy/llama.cpp, or `ps_oracle_scalar` evaluating expressions directly in C.
- **Example**: In GTI scoring, `prog` cases use Python's `exec` + test assertions as an independent oracle — the candidate code is actually executed on test inputs rather than string-matched.

### Fixture (overview)
- **Aliases**: test fixture, GGUF fixture, file fixture
- **Casual**: A person or thing that is a permanent part of a place (or a scheduled sports match).
- **Programming**: Fixed, known setup data, files, or state prepared before running tests so results are reproducible (e.g., a small known synthetic `.gguf` file, or a fixed source file with deliberate bugs for debugger tests like `source_debuggee.cpp`).
- **Example**: `F:\rawrxd\test_min_model.gguf` and `source_debuggee.cpp` are test fixtures. A tiny 1 KB `dummy.gguf` is a fixture for header-parsing tests — not a real neural network!

### Harness (overview)
- **Aliases**: test harness, acceptance harness, soak harness
- **Casual**: Straps put on a horse to attach it to a cart, or a climbing safety harness.
- **Programming**: The outer scaffolding program that launches the code under test, feeds inputs, captures outputs, applies timeouts, and records pass/fail results (e.g., `run_genesis.py`, `ctest`, `ctx_gates_v2.py`).
- **Example**: `run_genesis.py` is the GTI harness: it decides *how* to call `genesis.exe` (`--learn`, `--load --ask`, fallback to `--mind ... ask`) and extracts `final_answer` or `answer`. The harness is not the model itself — changing harness fallback rules changes measured scores!

### Sink (overview)
- **Aliases**: sinkhole, sink function, event sink
- **Casual**: The basin in a kitchen or bathroom with a drain.
- **Programming**: Something that consumes/receives data or events (a log sink receives log lines; an event sink receives UI notifications). In security/RE, a **sink** is a dangerous function where untrusted input causes harm (`strcpy`, `system`, `CreateProcess`).
- **RE**: Source-to-sink analysis traces tainted user input (source, e.g. file read or network packet) to a dangerous API (sink, e.g. buffer copy or shell execution).

### Source (overview)
- **Aliases**: source code, source address, event source
- **Casual**: The origin of a river or a spring of water.
- **Programming**: Source code (human-readable `.c`, `.cpp`, `.asm`, `.py`), or the starting point of data flow (`src` address in a `memcpy(dst, src, n)` call!).
- **Example**: In `memcpy(dst, src, len)`, `src` is the source pointer (read from) and `dst` is the destination pointer (written to). If someone swaps `src` and `dst` in `gv_copy`, memory gets corrupted or crashes!

### Address (overview)
- **Aliases**: memory address, IP address, virtual address (VA), physical address (PA), base address
- **Casual**: The street name and house number on an envelope.
- **Programming**: A numeric label identifying a specific byte location in computer memory (virtual address, usually 48-bit used of 64-bit on x64 Windows, printed like `0x00007FF612340000`). Also a network IP address (`127.0.0.1`).
- **Example**: `Address: 0x10` in an access violation means the program tried to read or write byte address **16** — near the very bottom of memory where nothing is mapped!

### Pointer (overview)
- **Aliases**: ptr, LPVOID, PBYTE, HANDLE pointer
- **Casual**: Something that points, like a pointing stick or the finger on a hand.
- **Programming**: A variable whose value is a memory address of another object. Dereferencing (`*p`) reads or writes the memory at that address. Pointer arithmetic (`p + 1`) advances by `sizeof(*p)` bytes, **not 1 byte**!
- **Example**: If `p` is a `char *` at address `0x1000`, `p + 1` is `0x1001`. If `q` is a `CxFact *` at `0x1000` and `sizeof(CxFact)==48`, `q + 1` is `0x1030` (decimal 4144)! Forgetting this is a classic C bug.

### Null Pointer (NULL / nullptr / 0)
- **Aliases**: NULL, nullptr, nil, None, 0x0
- **Casual**: Nothing, zero, void.
- **Programming**: Special pointer value `0` meaning "points to nothing." Dereferencing it causes an access violation on Windows (low page is never mapped).
- **Example**: From your debugger report: `Exception: 0xC0000005, Operation: Write, Address: 0x10`. Address `0x10` = `16` decimal = `NULL + 16`. That strongly implies code did something like `p->field_at_offset_16 = value` where `p` was `NULL`! In `crash` at `source_debuggee.cpp:42` it was **deliberately injected** for testing the debugger's exception reporting.

### Dangling Pointer
- **Aliases**: use-after-free pointer, stale pointer
- **Casual**: Something hanging loosely without support.
- **Programming**: A pointer that still holds a memory address whose memory has already been freed (`gv_free` / `VirtualFree` / `delete` / function returned). The address looks numeric and plausible, but touching it is undefined behavior and often causes `0xC0000005`.
- **Example**: If `c->pages` is freed and reallocated by `page_ensure_cap`, any local `CxPage *p` saved *before* the call now dangles and points to freed memory.

### Offset (overview)
- **Aliases**: off, byte offset, file offset, field offset
- **Casual**: Compensation ("the offset cost"), or a branch off a main road.
- **Programming**: A whole number of **bytes** measured relative to a starting point (start of file, start of struct, start of a section in memory). Unlike a pointer, an offset is small and only meaningful when added to a base.
- **Example**: In `cx_asan_test` diagnosis: `seg = b - pos` is an offset (length in bytes from `pos` to `b`). Writing `seg = b` treated an absolute end offset as a length and read past the end of the buffer.

### Magic Number / Magic Bytes
- **Aliases**: magic, magic constant, file signature, magic header
- **Casual**: A special magical number in folklore; or doing magic tricks.
- **Programming**: (a) An unexplained hardcoded constant in code that nobody knows the reason for ("magic number" — considered bad style unless named); (b) specific fixed bytes at the start of a file identifying its format.
- **Example**: `0x31544C4156464D52` (ASCII `"RMVLT1"` in little-endian — magic for `gv3_ramf.c` store files) and `0x43435847` (`"GXXC"` for `.cxi` context indexes) and `"GGUF"` at the start of `.gguf` files are **format magic bytes** so the loader immediately knows what kind of file it is opening.

### Handle (Windows HANDLE)
- **Aliases**: HANDLE, HWND, HMODULE, file handle, process handle
- **Casual**: The part of a cup or hammer you grip with your hand.
- **Programming**: An opaque integer/cookie returned by the OS (`HANDLE` from `CreateFileW`, `OpenProcess`, `CreateMutexW`) that you pass back to OS APIs to refer to an underlying kernel object without touching its internal memory directly.
- **Example**: `HANDLE h = CreateFileW(...)` returns a file handle. It is **not** a pointer you can dereference, and **not** the same type as `HWND` (window handle, used by `FindWindow`) or `HMODULE` (loaded DLL base address handle, also equal to `GetModuleHandle` result!). Leaking handles means never calling `CloseHandle`, which grows a process's handle table over a workday (FG009!).

### Buffer (overview)
- **Aliases**: buf, ring buffer, byte buffer, command buffer
- **Casual**: Something that softens a blow (buffer against impact), or a buffet table (homophone!).
- **Programming**: A contiguous block of memory used to temporarily hold data being moved between places (file buffer, network buffer, page `ram_text` buffer).
- **Example**: `char sent[4096]` is a 4,096-byte stack buffer in `parse_sentence`. Copying 5,000 bytes into `sent` without a length check overflows the buffer into adjacent stack memory and overwrites the return address — a classic vulnerability!

### Stack vs Heap
- **Aliases**: call stack, program stack, process heap, heap memory
- **Casual**: Stack = a neat pile of plates or papers; Heap = a messy pile of laundry on the floor!
- **Programming**: Call stack = fast automatic memory per thread (`LIFO` — last in, first out) holding local variables and return addresses (`RSP` points to the top). Heap = general dynamic memory pool (`malloc`, `VirtualAlloc`, `HeapAlloc`) for objects whose lifetimes outlive function calls. (Note: the data-structure "heap" used in priority queues is a different concept that shares the name!)
- **Example**: `char sent[4096]` inside `parse_sentence` lives on the **stack** and vanishes when the function returns. `np = (char *)gv_alloc(...)` allocates from the OS heap (`VirtualAlloc` under the hood) and lives until explicitly freed.

### Leak (overview)
- **Aliases**: memory leak, handle leak, resource leak, abstraction leak
- **Casual**: Water dripping through a hole in a pipe, or secret information leaked to journalists.
- **Programming**: Allocating or opening a resource (memory, file handle, mutex, GPU allocation, GDI brush) and losing all references to it without releasing it — so it can never be freed until the process exits. Metaphorically, "leaky abstraction" = a high-level API that exposes low-level complexity it was supposed to hide.
- **Example**: `FG009 — Resource leak absence over a workday simulation` checks that handle count and RSS do not grow progressively over 100 open/edit/generate cycles.
