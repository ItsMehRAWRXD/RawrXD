# Master Term-Collision Dictionary (Side by Side)

Every row below shows the same word (or abbreviation) and how its meaning changes depending on whether you are speaking casually, writing C/C++/CMake, or doing reverse engineering / OS internals.

## Part 1 — Curated High-Collision Terms

| Term | Casual meaning | Programming meaning | RE / OS / GPU / AI specific meaning |
|---|---|---|---|
| **AV** | Audio-Visual (projectors/speakers in a classroom) | Access Violation (`0xC0000005` memory fault) | Antivirus (`AV scanner`) in security chat — or Access Violation in crash dumps |
| **PC** | Personal Computer (Windows PC, PC gaming) | Program Counter — address of next instruction (`RIP` on x64) | `PC=0x...` hex address in registers means Program Counter, never Personal Computer! |
| **BP** | Blood Pressure (doctor visit) | Breakpoint (software `INT3` `0xCC` or hardware DR0–DR3) | Backpropagation (BP pass in neural training) — context decides |
| **Token** | Subway/arcade coin or casino chip | Lexer token (`T_IDENT`) or security token / auth bearer token | LLM subword token ID (`token_ids`); Windows security access token (`TokenUser`) |
| **Context** | Background of a story or situation | `CONTEXT` Win32 struct (saved CPU registers) or session state bag | LLM context window (`context_tokens`), paged context pages (`p_0000001.txt`) |
| **Gate** | Hinged metal door in a fence | Logic gate (AND/OR/XOR/NAND) in digital hardware | Acceptance gate FG001–FG180 in `FG_180_ACCEPTANCE_GATES.md` |
| **Commit** | Personal promise / commitment | `git commit` snapshot in repo history | `RAMF_Commit` transaction publish; `MEM_COMMIT` physical memory backing |
| **Freeze** | Liquid turning to solid ice | UI hang/freeze (`(Not Responding)`) — bad! | Immutable golden reference binary (`frozen` `782D6800` SHA-256) — good! |
| **Page** | Sheet of paper in a book | 4 KB MMU memory page (`PAGE_READWRITE`, 4,096 bytes) | 4,096-token context page (`p_0000001.txt` ~27 KB on disk!) |
| **Kernel** | Corn kernel / center of a nut | OS kernel (`ntoskrnl.exe` privileged Ring 0 core) | GPU compute kernel (parallel math shader) or 3×3 image convolution matrix |
| **Driver** | Person driving a car/truck | Test driver `main()` (`drv.c`) or compiler driver (`cl.exe`) | Kernel hardware `.sys` device driver (GPU driver) |
| **Shell** | Hard outer covering of egg/crab/nut | Command shell (`cmd.exe`, `pwsh.exe`, bash) | Shellcode — raw position-independent injected machine code payload |
| **Pass** | Pass a test (succeed) | One compiler/MASM pass over source/IR (`two-pass assembler`) | Neural network forward pass (`FG074` 24-layer forward pass) |
| **Expert** | Smart human specialist | MoE expert sub-neural-network (matrix multiply) | Registered compute provider struct (`RamfExpert` / `HX_EXPERT` with capability mask) |
| **Handle** | Grip on a cup or hammer | Opaque OS token `HANDLE` (`CreateFileW`, `CreateMutexW`) | `HWND` window handle vs `HMODULE` module base handle — handle ≠ pointer to object! |
| **Index** | Book topic index at back of book | Integer array position `arr[i]` or DB index | Git staging index (`.git/index`); inverted search index (`CompactPosting`); vocab integer ID |
| **Release** | Let go / free a prisoner or bird | Release build (`-C Release`) vs Debug build; `RELEASE=HELD` flag | `ReleaseMutex` — unlocking a mutex you must own (not freeing memory!) |
| **Scope** | Range/extent of a project or meeting topic | Lexical variable visibility (`{ ... }`) — where a name is known | Sandbox/audit boundary (`in scope` vs `out of scope`) or debug watch scope |
| **Lifetime** | How long a person or object lives | Duration that a variable's memory storage stays valid (stack frame life) | Contrast with **Scope**: pointer may outlive scope (`&local` returned!) and dangle |
| **Fault** | Personal blame ("it was my fault") | CPU exception interrupt — page fault (`#PF`) handled by OS normally! | Fault injection (`deep2_lostseq_failure_injection`) or unhandled AV crash |
| **Branch** | Limb growing off a tree trunk | Git branch pointer (`codex/genesis-native-push`) | CPU conditional/unconditional jump (`je`, `jmp` — branch prediction in CPU) |
| **Static** | Not moving / stationary | Function-local static persistence, file-scope linkage, class-shared member | Static electricity / radio static (different); `static_assert` = compile-time check |
| **Friend** | A close buddy you hang out with | C++ `friend` keyword granting private member access to a class/function | Purely compiler access control — no social relationship! |
| **Union** | Labor union or European Union | C `union` — struct fields overlapping at the SAME memory address | Python `set_a | set_b` is set union, but int `a | b` is bitwise OR |
| **Key** | Metal key opening a lock | Dictionary key (`map[key]`) or database primary key | Encryption/API secret key (never commit to Git!) or keyboard key (`VK_RETURN`) |
| **Table** | Furniture with legs and a flat top | Hash table / SQL database table | Jump table (`switch` compiled to address array) or CPU page table (MMU) |
| **Weight** | How heavy an object is (kg/lbs) | Graph edge cost (GTI shortest route weights!) or `weights` list | Neural network model weight matrix (`WEIGHTS_MODIFIED=0` = unedited AI weights) |
| **Teacher** | School teacher educating children | Teacher model in knowledge distillation (`TEACHER_REQUIRED_AT_RUNTIME 0`) | External teacher LLM — Genesis goal is no runtime teacher dependency |
| **Oracle** | Ancient Greek priest/fortune-teller | Test oracle = trusted reference calculator for expected answers | `score_lib.py` Python `exec` oracle or NumPy parity oracle |
| **Fixture** | Bathroom sink/toilet installed in a house | Test fixture = known input files/state (`source_debuggee.cpp`) for tests | Tiny synthetic `.gguf` fixtures (KB-size) vs real model GGUF (hundreds of MB) |
| **Harness** | Straps on a horse or climbing safety harness | Test harness script (`run_genesis.py`, `ctest`) running code and grading | Harness ≠ model: changing harness fallback rules changes measured scores |
| **Sink** | Kitchen sink with water drain | Data consumer (log sink, event sink) | Security sink = dangerous API (`strcpy`, `system`) fed by tainted source |
| **Source** | Spring where a river starts | Source code (`*.c`, `*.asm`) or source operand (`memcpy(dst, src, n)`) | Security taint source = untrusted user input entry point |
| **Pool** | Swimming pool of water | Memory pool / thread pool (pool of pre-created workers) | Resource pool allocated up-front for reuse |
| **Heap** | Messy pile of laundry | Dynamic memory heap (`VirtualAlloc`, `malloc`) vs stack | Binary heap priority queue (max-heap root = max element) — math structure! |
| **Stack** | Neat pile of plates | CPU call stack (`RSP`, stack frames, return addresses) | LIFO data structure (`push`/`pop`) — stack frames vs stack data structure |
| **Tree** | Tall plant with trunk and branches | Hierarchical nodes (`1 parent`, children leaves); AST parse tree | Git tree object (directory snapshot listing); decision/tree search |
| **Graph** | Line chart / bar chart of numbers | Vertices + edges network (nodes and links — not a chart!) | DAG (Directed Acyclic Graph) for dependencies; CFG (Control Flow Graph) in RE |
| **Bridge** | Structure spanning a river for crossing | Adapter/glue module connecting two interfaces (`Win32IDE_*Bridge.cpp`) | Bridge pattern (design pattern) or network bridge (Layer 2) |
| **Port** | Harbor where ships dock | TCP/UDP port (`127.0.0.1:11434` Ollama port) or porting to new OS | x86 I/O port (`in`/`out` instructions) in kernel hardware drivers |
| **Cache** | Hidden treasure stash | CPU cache / L1 L2 L3 / page cache in RAM | LLM KV cache (`KV_CACHE_ALLOCATED_BYTES`) or CMake `CMakeCache.txt` |
| **Lock** | Metal door lock with a key | Mutex / critical section / spinlock preventing concurrent access | File sharing lock (`ERROR_SHARING_VIOLATION`) on running `.exe` files |
| **Model** | Toy model airplane or fashion model | Data model / threat model (structure or security threat assumptions) | AI model file (`.gguf` weights + metadata, e.g. TinyLlama 668 MB) |
| **Oracle / Receipt** | Greek oracle; grocery store receipt slip | Test oracle = trusted checker; Receipt = signed/measured run JSON summary | Hash-bound receipts prove which exact binary SHA-256 produced results |
| **Cold start** | Starting an engine in winter without warming it | Cold start of process (FG141): fresh launch restoring from disk store | Hot path vs cold path; cold cache (empty caches) vs warm cache |
| **Artifact** | Ancient pottery or spearhead found at dig site | Build artifact (`.exe`, `.dll`, `.spv`, `.pdb` built outputs) | Evidence artifact or file hash inventory |
| **Candidate** | Person running for President / Mayor | Candidate binary being evaluated (`--candidate`), candidate plan/fix | Code synthesis candidates verified independently before acceptance |
| **Baseline** | Tennis court back line / base line | Reference baseline score/binary (`BE688C45` = 550 GTI baseline) | Baseline comparison for regression testing (new score vs baseline) |
| **Hotpatch** | Patch sewn onto a hot shirt? (No!) | Live memory patch (`VirtualProtect` + byte write) to a running process | Binary tensor hotpatch vs code detour hotpatch vs parameter server hotpatch |
| **Hook** | Metal hook to hang coats on | Callback hook / API interception to intercept function calls | Inline hook / IAT hook / VEH hook (Vectored Exception Handler hook) |
| **Thunk** | Sound of a dull thud (`thunk!`) | Tiny trampoline/jump stub forwarding a function call (import thunk) | IAT import thunk — table of function pointers resolved by Windows loader |
| **Trampoline** | Bouncy gymnastic mat | Stub executing displaced instructions and jumping back (hook trampoline) | Exception trampoline (kernel/user transition stub in OS kernel) |
| **Magic** | Wizards casting spells | Unexplained constant (`magic number`) OR format magic bytes (`GGUF`, `MZ`, `PE\0\0`) | Magic bytes identify binary file format regardless of `.txt` extension |
| **Packing** | Packing a suitcase for vacation | `#pragma pack(4)` = struct field alignment/padding packing (no compression!) | Executable packing (UPX encryption/compression of PE sections unpacked at runtime) |
| **Link** | Chain link or clickable web link | Linker linking `.obj` + `.lib` into `.exe` (`link.exe`) | Linked list `next` link pointer vs OS symbolic link (symlink/junction) |
| **Resolution** | New Year's resolution (personal promise!) | Screen resolution (`1920x1080` pixels) or timer resolution | Symbol resolution (`LNK2019`) or DNS domain name resolution to IP |
| **Binding** | Book spine binding / ski bindings | Variable-to-value binding or keyboard key binding (`Ctrl+S`) | Dynamic binding (late virtual dispatch) or GPU descriptor set binding |
| **Contract** | Legal paper signed with lawyers | Function contract: preconditions, postconditions, invariants | API contract / ABI contract or Windows `api-ms-win-*` API set contracts |
| **Idiom** | Saying like "raining cats and dogs" | Idiomatic code = natural conventional coding style in a language | C++ idiom (`RAII`, `xor eax,eax` zero idiom) |
| **Idempotent** | Sounds like a Harry Potter spell! | Running op N times has same effect as once (`git checkout b`, `set x=5`) | Contrast with **deterministic**: appending to a file is deterministic but not idempotent! |
| **Literal** | Opposite of figurative ("he meant it literally") | Literal constant written in code (`42`, `0xFF`, `"text"`) — not computed expression | Literal byte interpretation in parsers (escape sequences `\n`, `\0`) |
| **Empty vs Null** | Both mean "nothing is here!" | `NULL` = address 0 (deref crashes AV); `""` = valid address with length 0! | Blank `" "` = spaces (`strlen>0`); Zero `0` = real number (e.g., `5-5=0` right answer) |
| **Zero-CRT** | Zero-calorie soda? | Executable linked `/NODEFAULTLIB` without C Runtime (`printf`/`malloc` unavailable) | Only imports `KERNEL32.dll` — `dumpbin /imports` proves zero `MSVCRT`/`ucrt` imports |
| **CRT** | Old bulky glass TV monitor (Cathode Ray Tube) | C Runtime library (`libcmt`, `ucrt`, `msvcrt`) | `CRT` section vs `crt` initialization startup (`WinMainCRTStartup` vs zero-CRT entry) |
| **PE** | Physical Education (gym class at school) | PE (Portable Executable) — Windows `.exe`/`.dll` binary format | PE header `MZ` → `PE\0\0`, sections `.text` `.rdata`, RVAs vs file offsets |
| **Header** | Header of an email or HTML `<h1>` title | C/C++ `.h` header file (`#include "gv3.h"`) declaring types/prototypes | PE file header / GGUF header bytes (`magic`, version, counts at start of binary) |
| **Body** | Human body (flesh and bones) | Function body `{ ... }` containing statements of a function | HTTP request/response body vs headers; PE section body |
| **Symbol** | Peace symbol or $ dollar symbol | Symbol = named function/variable address resolved by linker | Debug symbols (`.pdb`) mapping hex addresses to source lines and variable names |
| **Mangling** | Shredding paper or crushing a can | C++ name mangling (`?foo@@YAX...` encoding parameter types for overloads) | `extern "C"` disables mangling so C `.obj` and C++ `.obj` link together (`LNK2019` hint) |
| **Thunk / IAT** | Dull thud sound | Import Address Table (IAT) — array of DLL function pointers in memory | IAT hook = patching pointer in IAT so indirect calls redirect to hook function |
| **Import / Export** | Import cars from Japan, export lumber abroad | C `__declspec(dllimport)`/`dllexport` — importing/exporting module functions | PE Import Table / Export Table parsed by `dumpbin /imports` and `/exports` |
| **API Set** | Set of related APIs | Windows `api-ms-win-*.dll` virtual contract DLLs resolved to `kernelbase.dll` | Seeing `api-ms-win-crt-*` imports proves CRT is linked (`genesis` forbids them) |
| **Overlay** | Putting a plastic overlay sheet on a diagram | Overlay layer (`overlay_begin`/`overlay_drain` in Mind — temporary hypothesis state) | Hypothetical overlay vs committed knowledge (`hyp_lead` in `tell_nl`) |
| **Overlay (UI)** | UI pop-up overlay | Annotation overlay (`Win32IDE_AnnotationOverlay.cpp` / `AnnotationOverlay.cpp`) | Transparent topmost window layer drawn on top of editor |
| **Lease / Leases (memory)** | Renting an apartment lease | Resource lease (GPU tensor slot/buffer lease claimed during inference) | Lease release on cancel (`FG080` checks leases freed at 1/2/4/8 threads) |
| **Fence (GPU)** | Wooden fence around a house yard | `VkFence` (`VK_SUCCESS`) synchronizing CPU waiting for GPU command completion | Pipeline memory barrier vs fence — fence is completion signal, barrier is visibility order |
| **Semaphore** | Semaphore flag signals (two flags) | `VkSemaphore` synchronizing GPU-to-GPU queues (not CPU!) | OS counting semaphore (`CreateSemaphoreW`) limiting concurrent resource access |
| **Dispatch** | Police dispatch radio sending cars out | Command dispatch (`CommandRouter`, intent dispatch routing NL to handlers) | `vkCmdDispatch` GPU compute workgroups launch or Win32 `DispatchMessage` |
| **Dispatch (intent)** | Intent routing | `Gv3_CliAskW` / `ask_nl` unified intent dispatch | Prevents `looks_math` from grabbing Python `def fn_1701_0` synthesis requests |
| **Oracle / Grounding** | Grounding an electrical wire to earth | Grounded answer = backed by retrieved facts/context (`context_grounded`) | Ungrounded hallucination vs grounded native answer; safety grounding |
| **Sandbox** | Children's sandbox box of sand | Restricted execution environment limiting what tools/process can touch | Tool authority (`FG117`) allow/deny list (`delete_system32` denied) |
| **Policy** | Insurance policy or government policy | Code rules enforcing allowed behaviors (`LocalOnlyPolicy.h`, `AgentToolAuthority`) | Offline policy gate (`OfflineMode`, `IsOffline`) blocking cloud calls |
| **Attestation** | Signing a sworn statement before a notary | Cryptographic proof/attestation of binary integrity or provenance | `Win32IDE_Attestation.cpp` / capability attestation tokens |
| **Beacon** | Lighthouse beacon light guiding ships | Beaconism five-primitive semantic fact engine (`gv3_sem_facts`) or status beacon | Beacon test harness (`BeaconDebugger`) — project internal module name |
| **Genesis / GenesisAI** | Book of Genesis (Bible) / word for origin or birth | Genesis = the native MASM/C reasoning engine in `src/asm/genesis/` | GenesisAI = GitHub repository `ItsMehRAWRXD/GenesisAI` (`genesis` Git remote) |
| **REAP** | Harvesting wheat with a sickle ("reap what you sow") | RawrXD bounded failure-recovery loop (detect → classify → bounded repair → verify/rollback) | REAP gates FG131–138, FG178–179 vs REAP model weight pruner (`src/reap/CompactPosting`) — project name reused in two subsystems |
| **CompactPosting** | Small compact post office? (No!) | `CompactPostingIndex` C++ inverted search index (token → sorted RecordIDs, `src/reap/CompactPosting.cpp`) — NOT mapped to FG064! | FG064 in authoritative `.md` is Model stream / memory-mapped load (`streaming_loader.cpp`) — mapping CompactPosting to FG064 is a classic mapping collision! |
| **Compact (compaction)** | Compact car (small car) or makeup compact | Context compaction (summarizing dialogue history into shorter text) | `Genesis_CompactCsr` graph CSR compaction (compressing graph adjacency arrays) vs lossless page eviction |
| **CSR (Graph)** | Corporate Social Responsibility | Compressed Sparse Row matrix adjacency layout (`Genesis_CompactCsr`) | Certificate Signing Request in crypto (CSR `.csr` file) — completely different! |
| **Token survival** | Surviving a zombie apocalypse | Audit chain term: ensuring generated token text survives formatting/correction intact (`TOKEN_SURVIVED`) | `SOURCE_WIRED != RUNTIME_REACHED != TOKEN_SURVIVED` means reaching code is not enough — output must actually emerge intact |
| **Teacher-free** | Classroom with no teacher present | `TEACHER_REQUIRED_AT_RUNTIME=0` — engine answers without calling an external LLM teacher model | Teacher-free accuracy metric (`TEACHER_FREE_ACCURACY`) vs 1111x self-acquisition |
| **1111x / 1111** | Four ones (`1111` binary = decimal 15!) | Genesis internal mode/capability acquisition mode name (`mode 1111x`, `1111X_DEMONSTRATED`) — NOT binary hex value! | In project logs `1111x` is a named feature/mode identifier, not a number |

---

## Part 2 — All Structured Wiki Entries With Multiple Meaning Buckets (Auto-generated)

These entries were automatically extracted from the structured `###` cards across pages `01`–`13` of this wiki (`docs/wiki/glossary.json`). Every entry below explicitly documents **both** a casual definition and at least one technical bucket:

### `.dll` (Dynamic-Link Library)
- **Aliases**: DLL, shared library, dynamic link library
- **Casual**: Pronounced "dill" — sounds like pickle.
- **Programming**: A PE binary loaded into a process's address space at runtime (`LoadLibraryW`), sharing code among many programs without each `.exe` carrying a copy.
- **Example**: `rawrxd_genesis_v3_api.dll` is the DLL tested by `tests/genesis_v3_test.py` (`genesis_v3_expr`, `genesis_v3_ramf` tests). If a DLL is missing when an `.exe` starts, Windows pops "The code execution cannot proceed because X.dll was not found" (or exits with `0xC0000135` STATUS_DLL_NOT_FOUND — **that's the Windows equivalent of the Linux `ldd` missing shared library failure!**).
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### `.gitignore` vs `.rawrxdignore`
- **Aliases**: gitignore, ignore patterns, ignored files
- **Casual**: Ignore = pretending you didn't hear someone calling your name.
- **Programming**: Text file listing filename glob patterns (`build/`, `*.obj`, `__*.txt`, `node_modules/`) that Git should skip showing as untracked and skip adding (`FG107 — Gitignore honored` — *"ignored files not shown as changes"*). Note: `.gitignore` does **not** stop Git from tracking a file that is **already tracked** — for tracked files you use `git rm --cached <file>`.
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### `Address: 0x10`
- **Casual**: The memory address it tried to write to is `0x10` = **16 decimal**. Normal programs never own memory down at address 16 — this is near-NULL pointer arithmetic (`NULL + 16`, i.e., writing to a field at offset `16` of a struct pointer that was `NULL` — or in `crash` of `source_debuggee.cpp`, a deliberately written bad pointer to test exception reporting!).
- **Programming**: The memory address it tried to write to is `0x10` = **16 decimal**. Normal programs never own memory down at address 16 — this is near-NULL pointer arithmetic (`NULL + 16`, i.e., writing to a field at offset `16` of a struct pointer that was `NULL` — or in `crash` of `source_debuggee.cpp`, a deliberately written bad pointer to test exception reporting!).
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### `Call` vs `Invoke` vs `Execute` vs `Run` vs `Dispatch`
- **Casual**: Call = phone call or shout; Invoke = invoke spirits in a magic ritual ("invoke the dark powers"); Execute = carry out a legal execution or plan ("execute the mission"); Run = jog in the park; Dispatch = dispatch couriers to deliver packages.
- **Programming**: All mean *"start running a function/command"* — with flavor differences: - **Call**: `foo()` in source code. Call stack = history of nested calls. - **Invoke**: invoke a method dynamically via reflection or pointer handle (`Invoke-Expression` in PowerShell — **security caution**: `Invoke-Expression` (`iex`) executes a string as PowerShell code, so passing untrusted strings to `iex` is command injection!). - **Execute**: run instructions/binary (`executable` = `.exe` file that can be executed by the OS). **Executable file** = program binary, as opposed to source file. - **Dispatch**: indirect routing of a request/command to the right handler function based on type, command string, or opcode — e.g., `Gv3_RunEarly` and `dispatch` tables (`genesis_query_dispatch`), GUI `WndProc` message dispatch (`DispatchMessage` in Windows!), shader `Dispatch` (`vkCmdDispatch`).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### `CMakeCache.txt`
- **Casual**: file storing cached configure variables. Changing compilers or many paths in CMake sometimes requires deleting `build/CMakeCache.txt` and reconfiguring ("reconfiguring CMake").
- **Programming**: file storing cached configure variables. Changing compilers or many paths in CMake sometimes requires deleting `build/CMakeCache.txt` and reconfiguring ("reconfiguring CMake").
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### `const`
- **Casual**: pointer/value is read-only after initialization — compiler rejects writes (`error C3892` assignment of read-only variable, or `C2663` calling non-const method on const object!). `const char *p` = pointer to constant characters (cannot modify characters via `p`, CAN change `p` to point elsewhere). `char * const p` = constant pointer (cannot change `p`, CAN modify characters). `const char * const p` = neither. Reading left-to-right or right-to-left (`const` applies to the thing immediately to its left — or right if none) takes practice!
- **Programming**: pointer/value is read-only after initialization — compiler rejects writes (`error C3892` assignment of read-only variable, or `C2663` calling non-const method on const object!). `const char *p` = pointer to constant characters (cannot modify characters via `p`, CAN change `p` to point elsewhere). `char * const p` = constant pointer (cannot change `p`, CAN modify characters). `const char * const p` = neither. Reading left-to-right or right-to-left (`const` applies to the thing immediately to its left — or right if none) takes practice!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### `constexpr`
- **Casual**: value can be computed at **compile time** (like a constant expression `constexpr int N = 4096;` usable for array sizes `char buf[N]`). `const` only promises you won't change it at runtime — `const int n = atoi(argv[1]);` is `const` but **not** `constexpr`!
- **Programming**: value can be computed at **compile time** (like a constant expression `constexpr int N = 4096;` usable for array sizes `char buf[N]`). `const` only promises you won't change it at runtime — `const int n = atoi(argv[1]);` is `const` but **not** `constexpr`!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### `Exception: 0xC0000005`
- **Casual**: The CPU/OS raised an **Access Violation** (see below).
- **Programming**: The CPU/OS raised an **Access Violation** (see below).
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### `EXCLUDE_FROM_ALL`
- **Casual**: a target property meaning `cmake --build` (with no `--target`) **skips building this target by default** unless you explicitly name it (`--target RawrXD_LSPServer`) or another target depends on it. FG041 explicitly cites LSP server being `EXCLUDE_FROM_ALL`.
- **Programming**: a target property meaning `cmake --build` (with no `--target`) **skips building this target by default** unless you explicitly name it (`--target RawrXD_LSPServer`) or another target depends on it. FG041 explicitly cites LSP server being `EXCLUDE_FROM_ALL`.
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### `File` vs `Folder` / `Directory` vs `Path` vs `Extension` vs `Drive`
- **Casual**: File = filing a nail, or file paperwork in an office cabinet; Folder = folded paper; Extension = adding an extension room to a house; Directory = phone directory book of names/numbers.
- **Programming**: - **Directory**: exact synonym for **folder** (Unix calls it directory `mkdir`, Windows GUI says folder — `CreateDirectoryW` creates a folder!). - **Path**: string describing location of a file/folder (`F:\rawrxd\src\asm\genesis\v3\gv3_context.c`). **Absolute path** starts with drive letter or root (`F:\...`, `/...`); **relative path** is relative to the current working directory (`src\asm\...` — `.\` current dir, `..\` parent directory!). Backslash `\` is Windows path separator; forward slash `/` also works in most Windows APIs (and is standard on Linux/macOS). - **Extension**: the suffix after the last dot (`.exe`, `.cpp`, `.asm`, `.gguf`) — **just a naming convention** telling humans and default programs what format it is! You can rename `genesis.exe` to `genesis.txt` and it still contains PE executable bytes; running `dumpbin` on it still parses PE headers, while Windows `CreateProcess` won't execute `.txt` by double-click association. Changing a file's extension does **not** convert its contents! - **Working directory / CWD**: the default folder a process resolves relative paths against. `F:\rawrxd` CWD caused our `kernel32.lib` stub trap — **always be aware of CWD when running builds and tests!**
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### `Literal` (Literally vs String Literal vs Literal Value)
- **Casual**: Literal means *exactly, actually* ("he took my words literally" — the opposite of figurative/metaphorical!).
- **Programming**: A **literal** is a fixed value written directly in source code itself — `"hello"` is a **string literal**, `42` is an **integer literal**, `0xFF` is a **hex integer literal**, `3.14` is a **float literal**, `true` is a **boolean literal**, `nullptr` is a pointer literal, `L"wide"` is a wide-character string literal.
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### `Method` vs `Function` vs `Procedure` vs `Routine` vs `Subroutine`
- **Casual**: Method = a way/system of doing something ("teaching method"); Function = a purpose ("the function of a hammer"); Procedure = a hospital surgery operation ("a medical procedure"); Routine = daily morning routine (brushing teeth every day); Subroutine = routine inside routine?
- **Programming**: All of them are **callable blocks of named code** — the difference is mostly historical/language convention: - **Function**: block that returns a value (`int add(int a, int b)` returns `int`). - **Procedure / Subroutine**: block called to do work that traditionally returns **no** value (`void`). In Pascal/BASIC/Fortran and FORTRAN people say subroutine/procedure. In x86 assembly every `CALL`ed block is informally called a subroutine/procedure/function regardless of return value (if it returns anything, it's in `RAX` by convention!). - **Method**: a function **bound to an object/class** (`idx.add_record(...)` — its first hidden argument in C++ is `this` pointer pointing to `idx`!). A C++ "member function" is a method. - **Lambda / Closure**: an anonymous inline function value you can pass around like data (defined right at the call site with `[&](args) { ... }` syntax — in our `ramf_fg_tests.cpp` lambdas `[&]() { ... }` captured variables by reference to run threads).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### `mutable`
- **Casual**: allows a specific member field of a `const` object to be modified anyway — e.g. `mutable QMutex m_mutex;` in our `copilot-instructions.md` so `applyPatch(...) const` can still lock the mutex while keeping all other data read-only!
- **Programming**: allows a specific member field of a `const` object to be modified anyway — e.g. `mutable QMutex m_mutex;` in our `copilot-instructions.md` so `applyPatch(...) const` can still lock the mutex while keeping all other data read-only!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### `Name` vs `Address` vs `Handle` vs `Identifier` (Symbol vs Variable)
- **Casual**: Name = your personal name ("Sarah"); Handle = name handle on a hammer or Twitter username handle (`@username` — social media handles!). Address = street address.
- **Programming**: - **Identifier**: legal name token used in code to refer to variables, functions, types (must follow language rules — starts with letter or `_`, no spaces, not a reserved keyword like `int` or `return`). - **Keyword / Reserved word**: words that are part of the language grammar itself and cannot be used as variable names (`int`, `return`, `if`, `for`, `switch`, `struct`). Note `context` or `token` are **not** C keywords — they are ordinary identifiers, which is why our structs use them freely! - **Namespace**: named container for identifiers preventing naming collisions between libraries (C++ `namespace std { ... }` — without namespaces two libraries both defining `struct Node` collide at link/compile time!). C has no namespaces, which is why C functions are prefixed (`gv_`, `gv3_`, `RAMF_`, `hx_`) — **prefixes are manual C namespaces**!
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### `new` / `delete` vs `malloc` / `free`
- **Casual**: `new` allocates memory **and calls constructor**; `delete` calls destructor **and frees memory**. `malloc`/`free` (or `VirtualAlloc`/`VirtualFree`) only handle raw bytes with no constructors/destructors. Mixing `new` with `free` or `malloc` with `delete` corrupts heap metadata and crashes!
- **Programming**: `new` allocates memory **and calls constructor**; `delete` calls destructor **and frees memory**. `malloc`/`free` (or `VirtualAlloc`/`VirtualFree`) only handle raw bytes with no constructors/destructors. Mixing `new` with `free` or `malloc` with `delete` corrupts heap metadata and crashes!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### `Operation: Write`
- **Casual**: The instruction tried to **store/write** bytes into memory (not read them). Knowing Read vs Write matters: writing to a string literal in `.rdata` or to a code page `.text` fails even though reading it works fine!
- **Programming**: The instruction tried to **store/write** bytes into memory (not read them). Knowing Read vs Write matters: writing to a string literal in `.rdata` or to a code page `.text` fails even though reading it works fine!
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### `Parameter` vs `Argument` (Yes, They Are Subtly Different!)
- **Casual**: Parameter = boundary or limit setting ("parameters of the debate"); Argument = verbal fight or disagreement between two people ("they had an argument"!).
- **Programming**: Both refer to inputs passed to a function, with a precise distinction: - **Parameters**: the **names/placeholders in the function definition** — in `void greet(const char *name)`, `name` is the parameter. - **Arguments**: the **actual values you pass at the call site** — in `greet("Alice")`, `"Alice"` is the argument. - In everyday programmer speech people use them interchangeably, which is fine 95% of the time — until someone says *"variadic arguments"* (`args` list in `main(int argc, char **argv)` — `argc` = **arg**ument **c**ount, `argv` = **arg**ument **v**ector!).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### `RAMF_Abort(s)`
- **Casual**: **Throw the draft sheet in the trash** and unlock the door. The ledger on disk and the latest committed version are **exactly as they were before `RAMF_Begin`**.
- **Programming**: **Throw the draft sheet in the trash** and unlock the door. The ledger on disk and the latest committed version are **exactly as they were before `RAMF_Begin`**.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### `RAMF_Begin(s)`
- **Casual**: Pull out a fresh **draft sheet** (transaction workspace) copying the current latest version's items onto it. Keep the office door locked until commit or abort.
- **Programming**: Pull out a fresh **draft sheet** (transaction workspace) copying the current latest version's items onto it. Keep the office door locked until commit or abort.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### `RAMF_Commit(s, &version)`
- **Casual**: Stamp the draft sheet with the **next version number** (e.g. Version 2, parent Version 1), write **audit entries** describing who wrote what and when, compute SHA-256 hashes over everything, and **atomically swap** the ledger file on disk using a temp file + `MoveFileExW`.
- **Programming**: Stamp the draft sheet with the **next version number** (e.g. Version 2, parent Version 1), write **audit entries** describing who wrote what and when, compute SHA-256 hashes over everything, and **atomically swap** the ledger file on disk using a temp file + `MoveFileExW`.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### `RAMF_Open(path, maxVersions, maxBytes, &err)`
- **Casual**: Open the ledger book (and lock the office door with a `Global\` named mutex so nobody else edits while you work). `maxVersions` = how many historical versions of pages we keep in the book; `maxBytes` = maximum total bytes of version bodies allowed inside the book.
- **Programming**: Open the ledger book (and lock the office door with a `Global\` named mutex so nobody else edits while you work). `maxVersions` = how many historical versions of pages we keep in the book; `maxBytes` = maximum total bytes of version bodies allowed inside the book.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### `RAMF_Read(s, version, key, out, cap, &len)`
- **Casual**: Read key `key` from version `version` (`version = 0` means **current head** / newest committed version). Outside a transaction, it loads and validates the whole file image under the mutex so every read is a **consistent snapshot** (no torn reads!).
- **Programming**: Read key `key` from version `version` (`version = 0` means **current head** / newest committed version). Outside a transaction, it loads and validates the whole file image under the mutex so every read is a **consistent snapshot** (no torn reads!).
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### `RAMF_Rollback(s, old_version, &new_version)`
- **Casual**: Copy the contents of an **old version** forward as a **brand-new version** at the head of the ledger. History is **append-only** — rolling back to v1 does **not** erase v2; it creates v3 whose contents equal v1! That is the exact same philosophy as `git revert` (safe) versus rewriting history.
- **Programming**: Copy the contents of an **old version** forward as a **brand-new version** at the head of the ledger. History is **append-only** — rolling back to v1 does **not** erase v2; it creates v3 whose contents equal v1! That is the exact same philosophy as `git revert` (safe) versus rewriting history.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### `RAMF_Write(s, key, data, len)`
- **Casual**: Write or replace an entry **on your draft sheet only**. Nobody outside sees it yet. (`RAMF_Delete` erases an entry from the draft.)
- **Programming**: Write or replace an entry **on your draft sheet only**. Nobody outside sees it yet. (`RAMF_Delete` erases an entry from the draft.)
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### `SetUnhandledExceptionFilter` vs SEH vs Signal Handlers
- **Aliases**: `SetUnhandledExceptionFilter`, `UnhandledExceptionFilter`, top-level SEH filter
- **Casual**: An exception filter is like a coffee filter for exceptions — deciding which pass through and which get caught.
- **Programming**: A last-resort Windows callback function you register to catch an exception **only if** no `__try/__except` block in the program handled it. It receives `EXCEPTION_POINTERS` (containing `ContextRecord` with CPU registers `Rip`, `Rsp` and `ExceptionRecord` with `ExceptionCode` and `ExceptionAddress`), so you can write a minidump and print the exact faulting instruction before process exit!
- **Example**: Our recommended debugging method for the page-2 AV was `SetUnhandledExceptionFilter` printing `ep->ExceptionRecord->ExceptionCode` and `ExceptionAddress - GetModuleHandle(NULL)` — computes the **exact RVA** in `gv3_context.c` that faulted!
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### `Start-Process` vs `&` vs `Start-Job` (PowerShell Background Execution)
- **Aliases**: Start-Process, Start-Job, background process, detached process
- **Casual**: Detached = emotionally distant; Background = wallpaper on your phone screen!
- **Programming**: - `Start-Process -FilePath python.exe -ArgumentList ... -PassThru`: launches a **separate OS process** (returns immediately with process object `.Id` PID). Does not block the PowerShell console. With `-RedirectStandardOutput file.log -RedirectStandardError err.log`, its output goes straight to disk. - `Start-Job { ... }`: runs inside a PowerShell background runspace/job — **dies when its parent PowerShell session exits**! If you start a `Start-Job` and the tool terminal closes, the job gets killed unexpectedly. - `& program.exe args` in PowerShell: runs synchronously (blocks PowerShell prompt until program exits).
- **Source page**: [10-Windows-PowerShell-and-Shell-Traps.md](10-Windows-PowerShell-and-Shell-Traps.md)

### `struct`
- **Casual**: groups named fields into a contiguous record (`struct CxFact { u32 subj, rel, obj, ...; }`). In C++ default access is `public` for `struct`, `private` for `class` (otherwise identical!). In C there are no class methods (only function pointers).
- **Programming**: groups named fields into a contiguous record (`struct CxFact { u32 subj, rel, obj, ...; }`). In C++ default access is `public` for `struct`, `private` for `class` (otherwise identical!). In C there are no class methods (only function pointers).
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### `taskkill` (`/F`, `/T`, `/IM`, `/PID`) vs `Stop-Process`
- **Aliases**: taskkill, Stop-Process, kill process
- **Casual**: Kill = murder in a crime movie — in computing it just means forcibly terminating a software process!
- **Programming**: Terminating a running process from outside (`TerminateProcess` Windows API under the hood): - `taskkill /F /PID 1234`: forcibly kill process with PID 1234 (`/F` = force). - `taskkill /F /T /PID 1234`: kill process **and its entire child process tree** (`/T` = tree)! Essential when a script spawned `cmd.exe` which spawned `cl.exe` or `python.exe` and you only kill the top parent leaving orphan grandchildren running. - `taskkill /F /IM genesis.exe`: kill **all** processes named `genesis.exe` (`/IM` = image name) — **be careful**: this kills every test session's `genesis.exe`, not just yours! Prefer `/PID` or `/T` with exact PIDs.
- **Source page**: [10-Windows-PowerShell-and-Shell-Traps.md](10-Windows-PowerShell-and-Shell-Traps.md)

### `vcvars64.bat` (Visual Studio Developer Environment Script)
- **Aliases**: vcvars64, vcvars, Developer Command Prompt
- **Casual**: Sounds like a vitamin name ("Vita-verse 64"!).
- **Programming**: Batch file installed with Visual Studio BuildTools that sets environment variables (`PATH` to `cl.exe`, `link.exe`, `ml64.exe`, `dumpbin.exe`; `INCLUDE` to MSVC/Windows SDK headers; `LIB` to MSVC/Windows SDK `.lib` files) for the **current command window**. Without running `vcvars64.bat` (or launching from a Developer PowerShell), `cl` is not found (`'cl' is not recognized as an internal or external command`) or `INCLUDE`/`LIB` are unset causing thousands of missing header errors!
- **Source page**: [10-Windows-PowerShell-and-Shell-Traps.md](10-Windows-PowerShell-and-Shell-Traps.md)

### `volatile`
- **Casual**: **not** "chemically explosive"! In C/C++ and embedded/kernel code, `volatile` tells the compiler *"this memory location can change outside this function's control (e.g. hardware register, DMA, another process writing shared memory) — do NOT cache it in a CPU register, re-read it from memory every time you access it!"* In our `gv3_context.c` and `gv3_ramf.c` code you saw `static volatile LONG64 g_freq;` (updated via `InterlockedCompareExchange64`). Note: `volatile` alone does **not** provide multi-thread synchronization — you still need mutexes/interlocked ops for compound updates!
- **Programming**: **not** "chemically explosive"! In C/C++ and embedded/kernel code, `volatile` tells the compiler *"this memory location can change outside this function's control (e.g. hardware register, DMA, another process writing shared memory) — do NOT cache it in a CPU register, re-read it from memory every time you access it!"* In our `gv3_context.c` and `gv3_ramf.c` code you saw `static volatile LONG64 g_freq;` (updated via `InterlockedCompareExchange64`). Note: `volatile` alone does **not** provide multi-thread synchronization — you still need mutexes/interlocked ops for compound updates!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Abandoned mutex
- **Casual**: a process owning a mutex exits/crashes **without** calling `ReleaseMutex`. Windows wakes waiting threads with return code **`WAIT_ABANDONED` (`0x80`)** instead of `WAIT_OBJECT_0` (`0`) — warning you "you own it now, but whoever had it died and may have left shared state half-updated!"
- **Programming**: a process owning a mutex exits/crashes **without** calling `ReleaseMutex`. Windows wakes waiting threads with return code **`WAIT_ABANDONED` (`0x80`)** instead of `WAIT_OBJECT_0` (`0`) — warning you "you own it now, but whoever had it died and may have left shared state half-updated!"
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### ABI vs API
- **Aliases**: ABI (Application Binary Interface), API (Application Programming Interface)
- **Casual**: They sound almost identical when spoken quickly ("ay-bee-eye" vs "ay-pee-eye") and people confuse them constantly.
- **Programming**: - **API**: Source-code level contract — function names, parameters, structs written in header files (`.h`) so you can `#include` and write code against them. - **ABI**: Binary machine-code level contract — how arguments land in registers or on the stack, struct byte layout/alignment/padding, name mangling, exception unwind metadata, calling conventions. Two compilers can share an **API** (same `.h` compiles!) yet break **ABI** at link/runtime!
- **Example**: `hx_expert_abi.h` and `FG154` HexMag `HX_EXPERT` ABI define the exact binary struct layout of experts so separately-compiled `.asm` and C++ modules can pass structs safely.
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### Abstention / Fail-Closed vs Hallucination
- **Aliases**: abstain, abstention, fail closed, FAIL_CLOSED, decision abstain, hallucination
- **Casual**: Abstain = politely refusing to vote or drink ("I abstain"). Fail closed = a door that automatically locks when power fails (safe!). Hallucination = seeing imaginary things.
- **Programming**: - **Abstention**: when a question concerns unknown data/units or lacks grounding, the engine explicitly says it doesn't know (or emits `decision abstain` / `FAIL_CLOSED unknown unit Bzuak.`) instead of guessing a plausible-sounding number. - **Hallucination**: generating confident but fabricated or ungrounded facts (e.g., converting `"1 Bzuak in Xzgjr"` into a made-up numeric conversion rate). - **Fail-closed design**: on doubt, error, missing evidence, or internal verification failure, the system **defaults to a safe refusal/hold (`RELEASE=HELD`, `CERTIFIED=0`, `abstain`)** rather than fail-open (proceeding as if everything were fine!).
- **Example**: GTI `abstain` category tests invented fake unit names (`Bzuak`, `Xzgjr`, `Fdheb`, `Hronu`). Answering `2` fails; returning `FAIL_CLOSED unknown unit Bzuak.` passes — we verified this exact behavior in our 64/64 smoke run. FG143 specifically measures ≥90% abstention rate on 100 unknown queries.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Abstention in Tests vs Skip in Tests vs XFAIL
- **Aliases**: skip, xfail, expected failure, abort test
- **Casual**: Skip = hop while walking; XFAIL = X marks the spot on fail!
- **Programming**: - **Skip**: test did not run because prerequisite is missing (`SKIP_RETURN_CODE=77`). Not a pass and not a failure. - **Expected failure (XFAIL)**: a test that is *expected* to fail right now because of a known bug — in pytest/xUnit, an XFAIL that **unexpectedly passes** (`XPASS`) often triggers a warning or failure to force updating the expectation once fixed. - **Abstention (AI answer)**: the program's *answer* was "I don't know." For an `abstain` benchmark item, abstaining is a **PASS**! For a math question with a known answer, abstaining is a **wrong answer / fail**. Context matters!
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### ACID (Atomicity, Consistency, Isolation, Durability)
- **Aliases**: ACID properties
- **Casual**: Acid is a corrosive chemical you put in a battery, not a database design!
- **Programming**: Four classic guarantees of database transactions: - **A — Atomicity**: all-or-nothing (abort = zero changes). - **C — Consistency**: database moves from one valid state to another valid state (invariants/checksums hold). - **I — Isolation**: concurrent readers/writers do not see each other's half-finished work (RAMF serializes transactions with a mutex and gives readers version snapshots). - **D — Durability**: once `Commit` returns success, data survives process exit and power loss because it was flushed (`FlushFileBuffers` / `MOVEFILE_WRITE_THROUGH`) to disk.
- **Example**: `FG151` acceptance criteria *"commit → durable; abort → previous state intact"* directly test Atomicity and Durability.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Active Context vs Total Context (`active_context_tokens` vs `context_tokens`)
- **Aliases**: active context, total context, context budget, retained budget
- **Casual**: Active = currently doing something; Total = entire sum.
- **Programming**: In `gv3_context_cfg`: - `context_tokens` (`GENESIS_CONTEXT_TOKENS=2000000`): the **total logical context window capacity** the engine supports ingesting/addressing (2 million tokens). - `active_context_tokens` (`GENESIS_ACTIVE_CONTEXT_TOKENS=32768`): the **working RAM window** size — how many tokens' worth of pages are kept hot in RAM simultaneously (32K tokens = 8 pages of 4K). Older pages live on disk in the paged store and are indexed for recall without needing to sit in RAM.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Address (overview)
- **Aliases**: memory address, IP address, virtual address (VA), physical address (PA), base address
- **Casual**: The street name and house number on an envelope.
- **Programming**: A numeric label identifying a specific byte location in computer memory (virtual address, usually 48-bit used of 64-bit on x64 Windows, printed like `0x00007FF612340000`). Also a network IP address (`127.0.0.1`).
- **Example**: `Address: 0x10` in an access violation means the program tried to read or write byte address **16** — near the very bottom of memory where nothing is mapped!
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Address Sanitizer (ASAN), Memory Leak Detector & Page Heap
- **Aliases**: ASAN, `/fsanitize=address`, page heap, Application Verifier
- **Casual**: Sanitizer = hand sanitizer gel; Page heap = heap of pages on a desk.
- **Programming**: Runtime instrumentation built into compiled code that checks every memory read/write for buffer overflows, use-after-free, and stack-use-after-return, immediately aborting with a detailed report naming the exact line and stack trace.
- **Example**: MSVC supports `/fsanitize=address`, but it requires linking its runtime (`LIBVCASAN.lib`) plus CRT libraries and `kernel32.lib`. Mixing it with zero-CRT `gv3_rt` / `F:\rawrxd\kernel32.lib` stub caused 130 unresolved `__imp_*` link errors in our earlier attempts. Using normal debug builds + targeted diagnostic logs (`fprintf` checkpoints, `SetUnhandledExceptionFilter` printing faulting RIP) found the `seg = b` vs `b - pos` bug without needing ASAN.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Alignment & `#pragma pack`
- **Aliases**: alignment, struct alignment, padding, `#pragma pack(push, 4)`
- **Casual**: Aligning = lining things up neatly in a row.
- **Programming**: CPUs prefer multi-byte values at addresses divisible by their size (8-byte pointer at multiple of 8). Compilers insert invisible **padding** bytes between struct fields to keep them aligned. `#pragma pack(push, 4)` tells MSVC to use a **maximum 4-byte alignment** for struct fields so structs pack tighter (no 8-byte gaps).
- **RE / Low-level**: **Packing (`#pragma pack`) is not ZIP compression!** It changes binary byte offsets of struct fields — which is why `gv3.h` uses `#pragma pack(push, 4)` on `GvSkill` and `GvCall` and asserts `sizeof(GvSkill) == 128` and `sizeof(GvCall) == 104` with `typedef char gv_chk1[...]` compile-time checks! Changing packing breaks file layouts or cross-language ABI compatibility.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Analogy
- **Casual**: Think of a scholar's desk vs library shelves. `context_tokens` = total books in the library (2M tokens). `active_context_tokens` = space on the scholar's desk for books open right now (32K tokens). `eviction` = putting closed books back on the shelf; `recall` = fetching a book back from the shelf by its index.
- **Programming**: Think of a scholar's desk vs library shelves. `context_tokens` = total books in the library (2M tokens). `active_context_tokens` = space on the scholar's desk for books open right now (32K tokens). `eviction` = putting closed books back on the shelf; `recall` = fetching a book back from the shelf by its index.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Anti-pattern
- **Casual**: a common coding/design habit that looks like a solution but causes worse problems in the long run (e.g., using global mutable state without locks, swallowing all exceptions silently and continuing in a corrupt state, or writing duplicate engine implementations for every new interface).
- **Programming**: a common coding/design habit that looks like a solution but causes worse problems in the long run (e.g., using global mutable state without locks, swallowing all exceptions silently and continuing in a corrupt state, or writing duplicate engine implementations for every new interface).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### API Set (api-ms-win-*.dll)
- **Aliases**: API set contract, virtual DLL, api-ms-win-core-*
- **Casual**: Sounds like an elite group ("a set of APIs").
- **Programming**: Windows "virtual" DLL names in import tables (like `api-ms-win-core-file-l1-1-0.dll`) that are not real files on disk — they are contract aliases resolved at runtime by the loader to the real DLL (often `kernelbase.dll` or `kernel32.dll`).
- **RE / Low-level**: If you inspect a normal MSVC-compiled program, you will see many `api-ms-win-crt-*.dll` imports (the **UCRT** — Universal C Runtime). Their presence proves the binary links against the Microsoft CRT, which is why our zero-CRT Genesis check explicitly rejects them and only allows `KERNEL32.dll`.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Array vs Vector (`std::vector`)
- **Casual**: Array = fixed-size contiguous block of elements (`int arr[100]`); `std::vector` = dynamically resizable array that allocates larger backing memory as you push elements (`push_back`) — amortized $O(1)$ append! Note `vec` vs vector in **math/ML**: a vector in ML is just a 1-D list of numbers (embedding vector)!
- **Programming**: Array = fixed-size contiguous block of elements (`int arr[100]`); `std::vector` = dynamically resizable array that allocates larger backing memory as you push elements (`push_back`) — amortized $O(1)$ append! Note `vec` vs vector in **math/ML**: a vector in ML is just a 1-D list of numbers (embedding vector)!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Artifact vs Object vs Target
- **Aliases**: artifact, build artifact, object file, `.obj`
- **Casual**: Artifact = an ancient vase or tool found by archaeologists; Object = a physical thing you can touch (chair, cup).
- **Programming**: Build **artifact** = any file produced by a build (`.exe`, `.dll`, `.lib`, `.pdb`, `.obj`, `.spv`, log files, test XML results). **Object file (`.obj`)** = compiled machine code for one translation unit before linking.
- **Example**: Reconciling FG052/FG172 ("every CTest-registered test has a built executable") means checking that test **artifacts** (`.exe` files) exist on disk for registered CTest test names — not just that CMake `.vcxproj` target files exist.
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### ASCII
- **Casual**: 1 byte per character (0–127).
- **Programming**: 1 byte per character (0–127).
- **Source page**: [10-Windows-PowerShell-and-Shell-Traps.md](10-Windows-PowerShell-and-Shell-Traps.md)

### Atomic Operation & Atomic Swap
- **Aliases**: atomic, atomic operation, atomic rename, atomic swap, `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)`
- **Casual**: Atomic = related to atoms or nuclear power ("atomic bomb").
- **Programming**: An **atomic** operation is one that happens **indivisibly** — observers see either *none* of it or *all* of it, never a half-finished state. (Atomos in Greek = "uncuttable / indivisible"!). In concurrency, atomic variables/operations (`std::atomic<int>`) guarantee lock-free indivisible read-modify-writes. In file writes, **atomic replace** writes the new file to a **temporary file** (`foo.ramftmp`), flushes it to disk, and then calls `MoveFileExW(tmp, target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` — Windows guarantees readers of `target` see either the complete old file or the complete new file, **never an empty half-written file**!
- **Example**: `RAMF` uses `gv_replace` (temp + `MoveFileExW`) for master and `.bak` so a power loss mid-write cannot leave a half-written corrupt master file — old version stays intact on disk.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Attach vs Detach vs Launch under Debugger
- **Aliases**: attach to process, detach from process, launch debuggee
- **Casual**: Attach = clip two papers together; Detach = unclip them.
- **Programming**: **Launch under debugger** = start a fresh process with `DEBUG_PROCESS` creation flag so the debugger controls it from instruction 0. **Attach** = take over debugging an **already running** process (via `DebugActiveProcess(pid)`). **Detach** = let an attached debuggee keep running freely without terminating it (`DebugActiveProcessStop(pid)`).
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Audit Trail vs Audit (Financial Audit)
- **Aliases**: audit, audit trail, audit log, Audit struct
- **Casual**: A tax audit — accountants checking your taxes to see if you cheated.
- **Programming**: Append-only chronological record of **who did what, when, from where, and with what result** (provenance). Never overwriting or hiding old entries (append-only, hash-chained).
- **Example**: `gv3_ramf.c` `Audit` struct (264 bytes) stores: - `seq` (monotonic sequence number — must increment by 1 with no gaps among retained records) - `time` (Windows `FILETIME` — 100-nanosecond ticks since Jan 1, 1601 UTC!) - `version` (store version where this entry was committed) - `pid` (**Process ID** of the process that performed the operation!) - `actor` (string — e.g. `USERNAME` or `"audit_agent"`, **who** did it) - `prov` (string — **provenance** / where the data came from, e.g. `"fg160_test"`) - `key` (which item was written/deleted) - `digest[32]` (SHA-256 of the **data payload** written — proves what bytes were written without storing megabytes of data inside the audit row) - `chain[32]` (SHA-256 linking previous audit row to this one — tamper-evidence!)
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Backlog / Parking lot / Parking
- **Casual**: `backlog` = list of tasks waiting to be done; `park it` = set a topic aside temporarily ("let's park this bug and finish the 2M context first"). A parking lot in meetings is a list of deferred discussion topics!
- **Programming**: `backlog` = list of tasks waiting to be done; `park it` = set a topic aside temporarily ("let's park this bug and finish the 2M context first"). A parking lot in meetings is a list of deferred discussion topics!
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Backup (`.bak`) vs Recovery vs Corruption (`.corrupt`)
- **Aliases**: `.bak` file, `RAMF_Backup`, `RAMF_Recover`, corruption recovery
- **Casual**: Backup = help/support from teammates ("call for backup!"), or backing up a car in a driveway!
- **Programming**: **Backup** is a spare copy of valid state kept for emergencies. **Recovery** (`RAMF_Recover`) detects that the primary file is damaged (checksum/SHA-256 mismatch or unreadable) and copies a validated `.bak` back over the master file **atomically**, while preserving the damaged original as `<file>.corrupt` so engineers can later inspect *how* it got corrupted (forensics!).
- **Example**: Our FG159 test deliberately overwrote 64 bytes at offset 120 with `"CORRUPT_MARKER_..."`. `RAMF_Open` returned `GV3_CORRUPT` because `filesum` SHA-256 no longer matched; `RAMF_Recover` returned `0`, created `.corrupt` with the damaged file, restored data from `.bak`, and `RAMF_Open` + `RAMF_Read` returned `"keep_me_safe_123"` intact. That is real, verified corruption recovery (not just a design doc!).
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Band-aid fix / Band-aid
- **Casual**: a quick superficial fix covering a symptom, not solving the underlying structural problem (like putting a sticky bandage on a machine's broken gear).
- **Programming**: a quick superficial fix covering a symptom, not solving the underlying structural problem (like putting a sticky bandage on a machine's broken gear).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Barriers (Memory Barriers / Pipeline Barriers)
- **Aliases**: pipeline barrier, memory barrier, `vkCmdPipelineBarrier`
- **Casual**: A barrier is a fence or obstacle blocking a road.
- **Programming**: GPU commands in a command buffer may run **in parallel or out of order** unless explicitly ordered. A **pipeline barrier** tells the GPU "make sure previous shader writes to memory are visible before later shader reads begin" (memory visibility + cache flush ordering between shader stages).
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Base Address / Image Base / HMODULE
- **Aliases**: load address, module base, base addr, HINSTANCE
- **Casual**: Base = bottom foundation of a building or a military base camp.
- **Programming**: Memory address where a DLL or EXE image starts in a process's virtual address space. For DLLs, `HMODULE` and `HINSTANCE` are literally this base address (`GetModuleHandleW(L"kernel32.dll")`).
- **RE / Low-level**: In modern Windows with **ASLR**, the base address is randomized per process — e.g. `0x00007FF612340000` in one run and `0x00007FF63A120000` in another. Therefore debuggers print addresses in two ways: absolute VA (`0x00007FF612340FA0`) or module-relative (`genesis.exe+0x4FA0` or RVA `0x4FA0`).
- **Example**: Earlier in `genesis.exe` stdout you saw `MODULE_BASE_HI=32759 MODULE_BASE_LO=...` — Genesis splits its 64-bit module base into two 32-bit halves to print without CRT `printf`! Combine `(hi << 32) | lo` to get the full 64-bit base address.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Bikeshedding (Parkinson's Law of Triviality)
- **Casual**: spending hours arguing over trivial surface details (like what color to paint the bike shed) while ignoring the big complex problem (building a power plant). Why nobody wants 10 meetings debating naming when the page-2 crash is open.
- **Programming**: spending hours arguing over trivial surface details (like what color to paint the bike shed) while ignoring the big complex problem (building a power plant). Why nobody wants 10 meetings debating naming when the page-2 crash is open.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Bitwise NOT (`~`) vs Logical NOT (`!`)
- **Casual**: `~x` flips every bit (0→1, 1→0). `!x` converts any nonzero `x` to `0` and `0` to `1` (boolean logic). `~0` = `-1` (all bits 1 in two's complement!), `!0` = `1`.
- **Programming**: `~x` flips every bit (0→1, 1→0). `!x` converts any nonzero `x` to `0` and `0` to `1` (boolean logic). `~0` = `-1` (all bits 1 in two's complement!), `!0` = `1`.
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Blocker
- **Casual**: a problem that prevents work from proceeding or a gate from passing (`FG139` was marked as a critical blocker). Not a "person who blocks doors" — a dependency bottleneck. `Blockers: none (CPU-only)` means nothing external stops running the gate.
- **Programming**: a problem that prevents work from proceeding or a gate from passing (`FG139` was marked as a critical blocker). Not a "person who blocks doors" — a dependency bottleneck. `Blockers: none (CPU-only)` means nothing external stops running the gate.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Boilerplate
- **Casual**: repetitive, standard code you must write every time to get basic setup done (`#include`, boilerplate `struct` fields, CMake target boilerplate). Borrowed from newspaper printing (steel boiler plates stamped with syndicated text ready to print).
- **Programming**: repetitive, standard code you must write every time to get basic setup done (`#include`, boilerplate `struct` fields, CMake target boilerplate). Borrowed from newspaper printing (steel boiler plates stamped with syndicated text ready to print).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Branch (Git) vs Branch (Compiler / Code)
- **Aliases**: branch, branch name, feature branch, main/master
- **Casual**: Branch = a tree limb growing off a trunk.
- **Programming**: - **Git branch**: a movable named pointer to a commit, letting you develop isolated lines of work (e.g. `codex/genesis-native-push`) without touching `main`. - **Compiler / assembly branch**: a **conditional or unconditional jump instruction** (`if`, `switch`, or `jmp`/`je` in assembly!). "Branch prediction" in CPUs = guessing whether an `if` jump will be taken so the CPU can speculatively execute ahead.
- **Example**: `FG164` cites `feature/sunshine-world-generator` — that's a **Git branch** (a different line of repo history), not on the current `codex/genesis-native-push` branch.
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### Breakage / Regression
- **Casual**: breaking previously working functionality. "Zero regressions" = all previously passing tests still pass.
- **Programming**: breaking previously working functionality. "Zero regressions" = all previously passing tests still pass.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Breakpoint (BP) — Software (`0xCC`) vs Hardware vs Conditional
- **Aliases**: BP, source breakpoint, soft breakpoint, int3, hardware breakpoint, conditional breakpoint
- **Casual**: A break point is where a pencil tip snapped or a sports game break point.
- **Programming**: A marker telling the debugger to pause target execution when code reaches a specific location (file + line number, function entry, or memory address).
- **RE / Low-level**: - **Software breakpoint (`INT3`, opcode `0xCC`)**: debugger **writes byte `0xCC` over the first byte of the target instruction** in memory! When CPU executes `0xCC`, it raises exception `EXCEPTION_BREAKPOINT` (`0x80000003`) to the debugger, which catches it, restores the original byte, rewinds `RIP` by 1, and notifies the user. That is why you cannot patch over a breakpoint without accounting for `0xCC`! - **Hardware breakpoint (DR0–DR3)**: uses CPU debug registers `DR0`–`DR3` (addresses) and `DR7` (settings) — no code bytes modified, limited to **4 addresses at once**, can also watch **memory reads/writes** (**data breakpoints**) or execution. - **Conditional breakpoint**: breakpoint with a boolean expression evaluated on every hit (e.g. "break only when `i == 500`"); only stops if condition is true.
- **Example**: `FG094 — Breakpoints set/hit` acceptance test checks that setting a BP at line 42 stops execution at line 42 (`source_debug_breakpoints` CTest passed!). `BP hit counting` counts how many times execution stopped at a given breakpoint.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Bridge (overview)
- **Aliases**: bridge pattern, software bridge, bridging
- **Casual**: A structure built over a river or road so people can cross.
- **Programming**: Adapter/glue module connecting two subsystems that use different interfaces or languages (for example C++ IDE calling a C or MASM engine).
- **Example**: `Win32IDE_AgenticBridge.cpp` or `V280Bridge_Impl.cpp` connect IDE UI actions to underlying engine functions.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Buffer (overview)
- **Aliases**: buf, ring buffer, byte buffer, command buffer
- **Casual**: Something that softens a blow (buffer against impact), or a buffet table (homophone!).
- **Programming**: A contiguous block of memory used to temporarily hold data being moved between places (file buffer, network buffer, page `ram_text` buffer).
- **Example**: `char sent[4096]` is a 4,096-byte stack buffer in `parse_sentence`. Copying 5,000 bytes into `sent` without a length check overflows the buffer into adjacent stack memory and overwrites the return address — a classic vulnerability!
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Buffer, Uniform, Storage & Host/Device Memory (Staging Buffer)
- **Aliases**: `VkBuffer`, `VkDeviceMemory`, UBO (uniform buffer), SSBO (storage buffer), staging buffer, host-visible vs device-local memory
- **Casual**: Buffer = cushion between two things; Staging = setting up stage props for a play.
- **Programming**: - **UBO (Uniform Buffer Object)**: small read-only constant parameters for shaders (matrices, row counts, dimensions). - **SSBO (Storage Buffer Object)**: large read/write arrays of data (tensors, output vectors). - **Host-visible memory**: GPU memory heap mapped so the **CPU** can read/write it directly via a pointer (`vkMapMemory`). - **Device-local memory**: fastest VRAM on the graphics card, often **not** directly CPU-readable. To move data from CPU to device-local VRAM fast, you copy into a **staging buffer** (CPU-visible temporary buffer) and record a GPU copy command (`vkCmdCopyBuffer`) into device-local memory.
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Buildings & construction
- **Casual**: *framework*, *scaffold*, *bridge*, *port*, *socket*, *stack*, *heap*, *gate*, *barrier*, *fence*, *pipeline*, *stub*.
- **Programming**: *framework*, *scaffold*, *bridge*, *port*, *socket*, *stack*, *heap*, *gate*, *barrier*, *fence*, *pipeline*, *stub*.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Byte Order (Endianness — Little-Endian)
- **Aliases**: little-endian, big-endian, endianness
- **Casual**: Endian comes from Jonathan Swift's *Gulliver's Travels* (Lilliputians who crack boiled eggs at the little end!).
- **Programming**: Order in which bytes of a multi-byte number are stored in memory. **x86/x64 is little-endian**: the least-significant byte is stored first.
- **RE / Low-level**: If you read 4 bytes `78 56 34 12` in a hex dump of a Windows binary, the 32-bit integer value is `0x12345678` — **you read hex bytes backwards in pairs**! This trips up everyone learning RE.
- **Example**: String `MAGIC` for RAMF is `0x31544C4156464D52`. In memory/file, its bytes are `52 4D 56 4C 54 31`? Wait — compute: low byte is `0x52` (`'R'`), then `0x4D` (`'M'`), then `0x56` (`'V'`), `0x4C` (`'L'`), `0x54` (`'T'`), `0x31` (`'1'`) → bytes `R M V L T 1` = `"RMVLT1"`. That matches ASCII `"RAMF"`? Actually `"RAMF1LTRM"` — check `bytes.fromhex('524d564c5431')` = `b'RMVLT1'`. Decoding magic strings requires little-endian byte order!
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Cache (overview)
- **Aliases**: CPU cache, KV cache, CMake cache, browser cache, page cache
- **Casual**: A hidden stash of valuable things (like buried treasure).
- **Programming**: A small, fast storage layer holding copies of data whose originals live somewhere slower, used to avoid re-fetching or recomputing.
- **Example**: CPU L1/L2/L3 cache (hardware), KV cache (attention keys/values for already-processed tokens in transformer decoding), `CMakeCache.txt` (stores configuration choices like `CMAKE_BUILD_TYPE` — deleting it forces full CMake reconfiguration!).
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Call Stack & Return Address
- **Aliases**: stack frame, return address, caller/callee
- **Casual**: Calling someone on the phone and calling back later.
- **Programming**: When function `A` calls function `B` with `CALL B`, the CPU pushes the address of the instruction *after* the `CALL` (the **return address**) onto the stack pointed to by `RSP`, and jumps to `B`. When `B` executes `RET`, the CPU pops that return address into `RIP` and resumes `A`.
- **RE / Low-level**: Because `RSP` moves down as functions call deeper (stacks grow toward lower addresses on x86/x64), you can walk backwards from the current `RSP` reading return addresses — that is how a **call stack** view reconstructs the chain of callers in a debugger!
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Callback
- **Casual**: function pointer (or function object) you **pass to** some framework/OS module so that it can "call you back" later when something happens (`SetUnhandledExceptionFilter(myCallback)`, `EnumWindows(myEnumProc, ...)`).
- **Programming**: function pointer (or function object) you **pass to** some framework/OS module so that it can "call you back" later when something happens (`SetUnhandledExceptionFilter(myCallback)`, `EnumWindows(myEnumProc, ...)`).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Caller vs Callee
- **Aliases**: caller function, callee function
- **Casual**: Caller = person making a phone call; callee = person receiving it (like employee/employer).
- **Programming**: Caller = function doing the calling; callee = function being called. Calling conventions specify whether the **caller** or the **callee** is responsible for cleaning up arguments on the stack and saving certain registers.
- **Example**: In the Microsoft x64 calling convention, the **caller** always allocates 32 bytes of **shadow space** on the stack before `CALL`, so stack cleanup (`add rsp, ...`) is always done by the caller.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Candidate vs Baseline vs Historical vs Frozen Binary
- **Aliases**: candidate binary, baseline binary, frozen binary, historical run
- **Casual**: Candidate = person running for political office ("presidential candidate"); Baseline = the back line on a tennis court or basketball court.
- **Programming**: - **Baseline** (`BE688C45` for original 550/1000 Genesis, `B014C043` for the 1000/1000 checkpoint): reference binary against which improvements/regressions are compared. - **Candidate**: a newly built `genesis.exe` being evaluated — must be tested in isolation (`run_genesis_candidate.py` writing to its own `runs/<MODEL_ID>` directory) without overwriting baseline results. - **Historical run**: saved results from a past run (`runs/genesis` = 550 score, `runs/GENESIS-CTX-B014C043` = 1000 score). Must never be overwritten or deleted to make a new run look good. - **Frozen binary**: exact byte-for-byte copy preserved so its hash never changes (e.g. `F:\rawrxd\bin\genesis\genesis.exe` at 49,152 bytes `782D6800...` or frozen copy `E:\rawrxd_build_tmp\genesis_BE_B014C043_frozen.exe`). "Freeze" here = **do not modify this file**, which is a *good thing* (protects integrity).
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### Capacity, `maxBytes`, `maxVersions` vs Eviction (LRU / FIFO)
- **Aliases**: capacity bound, size bound, maxBytes, maxVersions, eviction, LRU, FIFO
- **Casual**: Capacity = how much water a bucket holds. Eviction = kicking a tenant out of an apartment! FIFO = "First In, First Out".
- **Programming**: Bounded retention policy so a store never grows without limit. When exceeding limits, older items are **evicted** (removed from active retention): - **FIFO (First-In-First-Out)**: drop oldest-added items first (RAMF drops oldest versions by version ID when `nVersions > maxVersions` or cumulative version body bytes exceed `maxBytes`). - **LRU (Least Recently Used)**: drop items that have gone longest **without being accessed** (used by `page_evict_lru` in `gv3_context.c`, tracking `last_used` tick!).
- **Example**: `FG157 — RAMF size bound / eviction` acceptance: *"fill beyond cap → oldest evicted; no OOM"* and *"size log"* showing file size stays bounded.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Chain anchor
- **Casual**: When the log gets full (`MAX_AUDIT = 4096`) and oldest audit rows are trimmed to make room, the `chain` digest of the last dropped row is saved in the file header as `anchor[32]` so the hash chain continues unbroken from that anchor point! Our `verify_fg160_chain.py` independently verifies `SHA256(chain_prev || rec[:232]) == chain_cur` on the raw file bytes.
- **Programming**: When the log gets full (`MAX_AUDIT = 4096`) and oldest audit rows are trimmed to make room, the `chain` digest of the last dropped row is saved in the file header as `anchor[32]` so the hash chain continues unbroken from that anchor point! Our `verify_fg160_chain.py` independently verifies `SHA256(chain_prev || rec[:232]) == chain_cur` on the raw file bytes.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Closing the gap
- **Casual**: reducing the difference between current measured behavior and target behavior (`closing the 2.52% gap` or `closing the page-2 crash gap`).
- **Programming**: reducing the difference between current measured behavior and target behavior (`closing the 2.52% gap` or `closing the page-2 crash gap`).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Code 31 / Code 43
- **Casual**: Windows Device Manager problem codes. **Code 31** = "This device is not working properly because Windows cannot load the drivers required for this device." **Code 43** = device reported a hardware/driver failure and Windows stopped it. Tools like `deep2_gpu_code31_pnp_probe` and `deep2_gpu_code31_reset_smoke` test how the engine behaves under GPU driver failure injection (PnP = Plug and Play — Windows hot-plugging/unplugging hardware devices).
- **Programming**: Windows Device Manager problem codes. **Code 31** = "This device is not working properly because Windows cannot load the drivers required for this device." **Code 43** = device reported a hardware/driver failure and Windows stopped it. Tools like `deep2_gpu_code31_pnp_probe` and `deep2_gpu_code31_reset_smoke` test how the engine behaves under GPU driver failure injection (PnP = Plug and Play — Windows hot-plugging/unplugging hardware devices).
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Collision & Probing
- **Casual**: two different keys producing the **same bucket index** collide. Resolved via:
- **Programming**: two different keys producing the **same bucket index** collide. Resolved via:
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Commit (Git) vs Revision vs HEAD
- **Aliases**: commit, revision, rev, `HEAD`, commit hash
- **Casual**: HEAD = the top of your body ("put on your thinking cap"); Revision = revising a school essay.
- **Programming**: A **commit** is an immutable snapshot in Git history identified by a SHA-1 hash. A **revision** is just another word for a specific commit/version of the repo. **`HEAD`** (all caps) is a special pointer meaning **"the commit you are currently checked out on"** (normally pointing at your current branch name like `codex/genesis-native-push`, which in turn points at the latest commit hash). `HEAD~1` means "parent of HEAD" (one commit back); `HEAD~3` is 3 commits back.
- **Example**: `git rev-parse HEAD` prints the full 40-char hash of the commit currently checked out.
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### Commit (overview)
- **Aliases**: commit hash, git commit, RAMF commit, MEM_COMMIT
- **Casual**: To pledge or dedicate yourself to a course of action (or commit a crime).
- **Programming**: Either a Git repository snapshot record, a RAMF transaction publish operation, or `MEM_COMMIT` allocation of physical backing pages in Windows virtual memory.
- **Example**: `git commit` creates a 40-hex commit ID; `RAMF_Commit(s, &v)` increments `v` (version counter); `VirtualAlloc(..., MEM_COMMIT)` backs pages with RAM/pagefile.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Commit Count vs Gate Count vs File Count
- **Aliases**: commit count, modified files count
- **Casual**: A count is how many of something you have.
- **Programming**: When checking whether "all work was pushed to GitHub," the numbers to verify with commands are: - `git rev-parse HEAD` (local commit hash) == `git ls-remote origin refs/heads/<branch>` and `git ls-remote genesis refs/heads/<branch>` (remote branch hashes on both GitHub repos). - `git status --porcelain` — confirms zero **build-required** source files remain modified-uncommitted or untracked. - **Clean checkout reproducibility test**: `git clone --branch <branch> <github_url> <fresh_temp_dir>` into an empty directory, configure CMake and build `genesis` from that fresh clone with **no** files copied from `F:\rawrxd` — if that succeeds, nothing required to build is missing from GitHub (`FG059`).
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### Compiler Pass vs Code Pass
- **Aliases**: compiler pass, two-pass assembler, optimization pass
- **Casual**: Pass = pass the salt, or pass a test.
- **Programming**: One complete traversal of an intermediate representation by the compiler to perform a specific transformation or analysis (constant folding pass, register allocation pass). **Multi-pass assembler**: first pass computes all label addresses (instruction lengths known), second pass emits bytes with resolved offsets.
- **Example**: Forward references in MASM (`jmp ForwardLabel` before `ForwardLabel:`) are resolved across passes — that's why `ml64` can jump forward to labels defined 50 lines later in the file.
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### Connection
- **Casual**: established communication channel between client and server sockets (TCP 3-way handshake `SYN` → `SYN-ACK` → `ACK`; `TCP connection` = stateful stream; `UDP` = connectionless datagrams — packets fire-and-forget without guaranteed delivery, TCP guarantees ordered reliable delivery of bytes!). Loopback address `127.0.0.1` (or `localhost`) means traffic stays inside the local machine's network stack — never touches a physical network card or internet! That's why tests for local Ollama (`http://127.0.0.1:11434`) need **local** connectivity only, not internet access.
- **Programming**: established communication channel between client and server sockets (TCP 3-way handshake `SYN` → `SYN-ACK` → `ACK`; `TCP connection` = stateful stream; `UDP` = connectionless datagrams — packets fire-and-forget without guaranteed delivery, TCP guarantees ordered reliable delivery of bytes!). Loopback address `127.0.0.1` (or `localhost`) means traffic stays inside the local machine's network stack — never touches a physical network card or internet! That's why tests for local Ollama (`http://127.0.0.1:11434`) need **local** connectivity only, not internet access.
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Const correctness (`this` pointer)
- **Casual**: Non-`const` member functions cannot be called on `const` objects — that exact MSVC error `C2663` appeared in the project's `copilot-instructions.md` table because calling `.replace()` on a `const QByteArray` fails (`.replace()` mutates, so it isn't a `const` method — you must make a mutable copy first!).
- **Programming**: Non-`const` member functions cannot be called on `const` objects — that exact MSVC error `C2663` appeared in the project's `copilot-instructions.md` table because calling `.replace()` on a `const QByteArray` fails (`.replace()` mutates, so it isn't a `const` method — you must make a mutable copy first!).
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Constructor & Destructor
- **Casual**: Constructor = special function `ClassName(...)` run when an object is born (initializes fields — allocates memory). Destructor = `~ClassName()` run when object dies/goes out of scope (frees memory/closes handles). Casual "constructor" = construction worker building a house!
- **Programming**: Constructor = special function `ClassName(...)` run when an object is born (initializes fields — allocates memory). Destructor = `~ClassName()` run when object dies/goes out of scope (frees memory/closes handles). Casual "constructor" = construction worker building a house!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Context (overview)
- **Aliases**: ctx, session context, context window, thread context, `CONTEXT` struct
- **Casual**: The background or circumstances surrounding an event or statement ("out of context").
- **Programming**: Either (a) the data/history fed into a model or session, (b) a `struct` holding state for a request/task, or (c) in Win32, the saved CPU register set (`CONTEXT`) during a context switch.
- **Example**: `GENESIS_CONTEXT_TOKENS=2000000` (max logical context budget) vs Win32 `GetThreadContext(hThread, &ctx)` (saves `RIP`, `RSP`, `RAX`...).
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Context compaction / Summarization
- **Casual**: replacing long conversation history with a concise summary preserving goals, file paths, decisions, and current state so work can continue in limited context windows. (Compaction vs lossless eviction — compaction *summarizes/lossily compresses* dialogue, while context `eviction` of pages in `gv3_context.c` is *lossless* — page text is stored on disk!)
- **Programming**: replacing long conversation history with a concise summary preserving goals, file paths, decisions, and current state so work can continue in limited context windows. (Compaction vs lossless eviction — compaction *summarizes/lossily compresses* dialogue, while context `eviction` of pages in `gv3_context.c` is *lossless* — page text is stored on disk!)
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Context Index (`.cxi`), Vocabulary Interning & Token-ID Array
- **Aliases**: binary context index, `.cxi` file, vocab interning, `v_intern`, token array (`c->ids`)
- **Casual**: Intern = a student working a temporary unpaid job (internship)! In computing, *interning* has nothing to do with hiring students!
- **Programming**: - **String interning**: assigning each **distinct word/phrase string** a single integer ID (`1, 2, 3...`) and storing the string once in a vocabulary table (`c->vocab`), with a hash table (`c->vh`) for instant lookup. From then on, comparing two words is comparing **two integers** (`subj == id`) instead of comparing character by character! `"the"` appearing 200,000 times is stored **once** as a string and 200,000 times as a tiny integer ID. - **Token-ID array (`c->ids`, `u32` per token)**: flat array of `c->tokens` integers in the exact order tokens appeared in the text (so token at position `t` lives at `c->ids[t]`). At 2M tokens this array is `2,000,000 × 4 bytes = 8 MB` (`CONTEXT_TOKEN_ARRAY_BYTES`). - **`.cxi` index file**: serialized binary index on disk saving vocab strings, page metadata (`first_tok`, `ntok`, `bytes`), extracted `CxFact` structs, and the token-ID array (in format `version = 2`). Loading `.cxi` avoids re-parsing 2,000,000 tokens of text from scratch on every process restart.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Context Page (Token Page) vs Memory Page vs Resident / Non-Resident
- **Aliases**: context page, page tokens (`context_page_tokens`), page resident, page eviction, page flush, disk-backed page
- **Casual**: Page = sheet of paper in a book; Resident = person living in a house.
- **Programming**: In Genesis's `gv3_context.c`: - A **context page** is a chunk of text of up to `context_page_tokens` tokens (default **4,096 tokens** — NOT 4,096 bytes!). - **RAM-resident** (`p->resident = 1`, `p->ram_text != NULL`): the page's text string is currently loaded into RAM. - **Non-resident / Evicted from RAM** (`p->resident = 0`): text was unloaded from RAM to save RAM, but its complete text remains **safely persisted on disk** at `ctx\pages\p_0000007.txt` (`page_flush` writes `.tmp` + `MoveFileExW`). - **Lossless eviction** (`GENESIS_CONTEXT_EVICTION_LOSSLESS=1`): evicting a page from RAM does **not** lose its knowledge or facts — facts extracted from it stay indexed, and its full text can be reloaded from disk via `page_load_text` on demand. The opposite, lossy eviction, would throw information away permanently.
- **Example**: At 2M tokens, our measured run had `CONTEXT_PAGES_TOTAL=507` and `CONTEXT_PAGES_RESIDENT` bounded by `active_context_tokens / context_page_tokens` (32,768 / 4,096 = 8 pages max RAM-resident at once — so ~500 pages live on disk, 8 hot pages in RAM).
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Context rot
- **Casual**: when a model's quality degrades on long contexts or very long agent conversations because earlier important instructions get diluted/lost among thousands of tokens of tool outputs. Fix: compaction/summarization, fresh context windows, persistent external memory (RAMF/wiki!).
- **Programming**: when a model's quality degrades on long contexts or very long agent conversations because earlier important instructions get diluted/lost among thousands of tokens of tool outputs. Fix: compaction/summarization, fresh context windows, persistent external memory (RAMF/wiki!).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Context Window (LLM Context) vs Context Tokens
- **Aliases**: context length, context window size, `context_length`
- **Casual**: "Window" = glass window in a house or window in Windows OS; here it's a **sliding window** over a long text!
- **Programming**: Maximum number of tokens a transformer can directly attend to simultaneously (position embeddings and KV cache sized for `context_length`, e.g., 4096, 32K, 128K tokens). A **sliding context window** discards or compresses oldest tokens as new tokens exceed that window — **losing** direct access to beginning details if not paged or retrieved externally.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Contrast with paged lossless context
- **Casual**: a paged context architecture (`context_tokens=2000000`, `active_context_tokens=32768`) uses retrieval + paged disk store + indexed facts so distant pages are not destroyed when they leave the 32K active RAM window — first-exchange facts can still be recalled at 2M tokens (`CTX006`!).
- **Programming**: a paged context architecture (`context_tokens=2000000`, `active_context_tokens=32768`) uses retrieval + paged disk store + indexed facts so distant pages are not destroyed when they leave the 32K active RAM window — first-exchange facts can still be recalled at 2M tokens (`CTX006`!).
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### CPU vs GPU Reference Comparison & Parity Fixtures
- **Aliases**: ref, golden reference, CPU reference, argmax fixture IDs (`A01`, `A02`...)
- **Casual**: Reference = citing a book in an essay; Fixture = bathroom sink installed in your house.
- **Programming**: In GPU unit tests, a **CPU reference** computes the exact mathematically expected answer on the CPU (trusted ground truth), and a **fixture** is a named test case with specific shapes/edge cases: - `A01 rows=1`: single row edge case. - `A02 rows=256`: power-of-two size (shader workgroup size boundary!). - `A03 rows=257`: non-multiple of workgroup size (tests boundary guards — off-by-one bugs!). - `A06 rows=4096`, `A07 rows=32000`, `A08 rows=200064`: large tensors (multiple dispatches / multi-block reduction!). - `A11b` / `A14a` `ref=(..., inf)` and `A12` `ref=(..., -3.40282e+38)` (**`-FLT_MAX`**!): numerical extreme tests checking correct behavior on infinity and maximum float values. - `A16 zero-length ArgmaxDevice ok=0 (expect 0)`: empty-input negative test — must return failure/0 cleanly, **not crash**! - `A18 concurrent dispatch`: runs two argmax requests **A** and **B** at the same time to verify GPU descriptor state doesn't mix up request A's results with request B's (**isolation test**)!
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Crash Dump / Minidump (`.dmp`) vs Core Dump
- **Aliases**: minidump, crash dump, `.dmp`, `.mdmp`, core dump
- **Casual**: Dump = throwing garbage into a landfill, or taking a nap ("in the dumps").
- **Programming**: Snapshot of a process's memory, loaded modules, thread stacks, registers, and exception record captured **at the moment of a crash**, written to disk so a developer can open it later in WinDbg/Visual Studio and see the exact call stack and variables at crash time. A **minidump** (`MiniDumpWriteDump` from `Dbghelp.dll`) contains selected slices (stacks, registers, handles, optionally memory) rather than every byte of RAM.
- **Example**: `FG004 — Crash handling and minidump capture` acceptance test requires a readable `.dmp` + `.txt` context written by an unhandled exception filter (`SetUnhandledExceptionFilter`) on deliberate AV. Notice in `GENESIS_RECEIPTS.json` SG002 checks: `"VEH diagnostics propagate faults"` — Genesis uses VEH handlers to record diagnostic context when a fault occurs.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Critical example from this repo
- **Casual**: in `F:\rawrxd`, multiple nicknames point to different GitHub repos:
- **Programming**: in `F:\rawrxd`, multiple nicknames point to different GitHub repos:
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### Critical path
- **Casual**: the sequence of dependent gates/tasks that determines the shortest possible total time to finish. If a task on the critical path is blocked, the **whole release** is delayed even if side tasks finish. Non-critical path tasks have "slack" (free time they can be delayed without delaying release).
- **Programming**: the sequence of dependent gates/tasks that determines the shortest possible total time to finish. If a task on the critical path is blocked, the **whole release** is delayed even if side tasks finish. Non-critical path tasks have "slack" (free time they can be delayed without delaying release).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### CRT (C Runtime)
- **Aliases**: MSVC CRT, UCRT, libc, MSVCRT.dll, ucrtbase.dll, LIBCMT, MSVCRT
- **Casual**: Cathode Ray Tube (old big heavy TV/computer monitors!).
- **Programming**: The standard C library implementation providing `malloc`, `printf`, `strlen`, `memcpy`, file `fopen`, startup code, and exception runtime support. On MSVC it comes in **static** forms (`libcmt.lib` for `/MT`, `libcmtd.lib` for `/MTd`) or **dynamic** import forms (`msvcrt.lib`/`ucrt.lib` for `/MD`).
- **RE / Low-level**: Linking with CRT pulls in large initialization code and imports `api-ms-win-crt-*` DLLs. Zero-CRT ("no CRT" or `/NODEFAULTLIB`) avoids all of that by linking only `kernel32.lib` and using OS primitives (`VirtualAlloc`, `ReadFile`, `WriteFile`) directly.
- **Example**: CRT literally means two different things depending on whether someone says "CRT monitor" (1970s glass TV tube) or "CRT imports" (C runtime library).
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Dangling Pointer
- **Aliases**: use-after-free pointer, stale pointer
- **Casual**: Something hanging loosely without support.
- **Programming**: A pointer that still holds a memory address whose memory has already been freed (`gv_free` / `VirtualFree` / `delete` / function returned). The address looks numeric and plausible, but touching it is undefined behavior and often causes `0xC0000005`.
- **Example**: If `c->pages` is freed and reallocated by `page_ensure_cap`, any local `CxPage *p` saved *before* the call now dangles and points to freed memory.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Data leakage
- **Casual**: accidentally letting answers from the holdout set leak into training (or hardcoding test cases into source!) — destroys the validity of benchmark scores. That's why `GENESIS_RECEIPTS.json` lists `"SG002 held-out inference"` and `"held_out_correct"` in telemetry, and why we test synthesis on fresh generated problems, never fixtures memorized from the repo.
- **Programming**: accidentally letting answers from the holdout set leak into training (or hardcoding test cases into source!) — destroys the validity of benchmark scores. That's why `GENESIS_RECEIPTS.json` lists `"SG002 held-out inference"` and `"held_out_correct"` in telemetry, and why we test synthesis on fresh generated problems, never fixtures memorized from the repo.
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### Dead code
- **Casual**: code that never affects any program output (compiler optimizer eliminates it as "dead code elimination" — doesn't cause runtime bugs but bloats binary/source).
- **Programming**: code that never affects any program output (compiler optimizer eliminates it as "dead code elimination" — doesn't cause runtime bugs but bloats binary/source).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Debugger vs Debuggee
- **Aliases**: debugger host, debugee, target process
- **Casual**: Both sound like people at a bug-hunting event.
- **Programming**: **Debugger** = the tool that pauses, inspects, and controls another program (`Win32IDE_Debugger.cpp`, `source_debug_test.exe`). **Debuggee** = the program being debugged (`source_debuggee.exe`).
- **Example**: `source_debug_test.exe breakpoints <path_to_debuggee> <path_to_source>` is a test executable that drives the debugger on a child debuggee process.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Deep2, REAP & FabricSpace (Repo-Specific Subsystem Names)
- **Aliases**: Deep2, `Deep2Engine`, REAP, FabricSpace, fabric
- **Casual**: Deep2 sounds like deep-sea diving level 2; REAP = reaping/harvesting a wheat crop ("you reap what you sow"); Fabric = cloth material.
- **Programming**: These are **project-internal subsystem names**, not general industry standards — knowing them prevents searching the internet in confusion: - **Deep2**: RawrXD's native inference engine / GPU-CPU model execution stack (`src/deep2/`). - **REAP**: the bounded failure recovery / repair engineering loop — detect failure → classify → bounded repair attempts → verify via tests → rollback on failure or escalate when bounded attempts are exhausted (gates FG131–FG138, FG178–FG179). - **Fabric / FabricSpace**: execution fabric layer binding Deep2, model runtimes, and native operations together (`src/fabric/`, tests `fabric_core_test`, `fabric_runtime_test`, `fabric_model_test` etc.). - **HexMag**: shared native MoE V2 expert execution assembly library (`src/hexmag/hexmag_moe.asm` + `hx_expert_abi.h`). - **Sunshine**: the text-to-image world generator project (`FG164` references `feature/sunshine-world-generator` branch — an off-mainline branch, not something in `src/` on this branch!). - **Beaconism**: five-primitive semantic fact model used in Genesis semantic reasoning (`gv3_sem_facts.c` — referenced in our `gv3_unified_ask.c` comment: "Beaconism five-primitive semantic facts"). - **Beacons / GCF / SG002**: internal Genesis module/experiment codenames (`gcf_*.asm`, `SG002` acceptance suites with held-out inference and witness validation in `GENESIS_RECEIPTS.json`).
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Dequantization
- **Casual**: converting the 4-bit packed integers back into approximate FP32 floating-point numbers on the fly before multiplying (`quant_ops.c`, `Deep2B41PackedDot.cpp`).
- **Programming**: converting the 4-bit packed integers back into approximate FP32 floating-point numbers on the fly before multiplying (`quant_ops.c`, `Deep2B41PackedDot.cpp`).
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Determinism / Deterministic
- **Casual**: same input always produces the **exact same output** with no randomness. "Deterministic native rules" means C code computing answers mathematically rather than rolling weighted dice like sampling from a neural network at temperature 0.8.
- **Programming**: same input always produces the **exact same output** with no randomness. "Deterministic native rules" means C code computing answers mathematically rather than rolling weighted dice like sampling from a neural network at temperature 0.8.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Disassembler vs Decompiler vs Compiler
- **Aliases**: disasm, decomp, compiler
- **Casual**: Disassemble = taking a machine apart with a wrench; Decompile = reverse of compiling.
- **Programming**: **Compiler** (`cl.exe`, `ml64`): source code → machine code. **Disassembler**: machine code bytes → assembly text instructions (`mov rax, rbx`). **Decompiler**: machine code bytes → approximate high-level C-like pseudo-code (`if (v1 > 0) { ... }`).
- **RE / Low-level**: Decompilation is **lossy** — variable names, comments, macro names, and exact types were destroyed during compilation and can only be guessed. Never treat decompiled pseudo-code as exact source code!
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Dispatch vs Draw & Workgroups
- **Aliases**: dispatch, `vkCmdDispatch`, draw call, workgroup, local work size
- **Casual**: Dispatch = sending police cars to an emergency ("dispatch the police!"). Workgroup = a team of coworkers.
- **Programming**: **Dispatch** in compute shaders means telling the GPU to launch **thousands of parallel invocations** of a shader program (unlike a `draw` command which renders triangles). Work is organized into **workgroups** (a 3D grid `X × Y × Z` of workgroups, each containing `local_size_x` shader threads sharing fast on-chip "shared memory").
- **Example**: `[A08] rows=200064` in `deep2_argmax_fixtures` dispatches a compute kernel across a tensor of 200,064 rows to find the maximum value (`argmax`) on GPU — and the GPU result is compared against a **CPU reference (`ref`)**.
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Dogfooding (eating your own dog food)
- **Casual**: using your own product for real work to test it. Example: using `RawrXD-Win32IDE-Native` and `genesis.exe` on this repository itself rather than only toy examples.
- **Programming**: using your own product for real work to test it. Example: using `RawrXD-Win32IDE-Native` and `genesis.exe` on this repository itself rather than only toy examples.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Driver (overview)
- **Aliases**: device driver, test driver, compiler driver
- **Casual**: A person who operates a car or truck.
- **Programming**: (a) Kernel `.sys` module controlling hardware; (b) small test program `main()` that runs tests on a function; (c) compiler driver executable (`cl.exe`, `clang.exe`) that orchestrates compilation and linking.
- **Example**: `drv.c` in `FG145` is a **test driver** checking `add(3,4)==7`, not a hardware device driver!
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Encapsulation
- **Casual**: bundling data and functions operating on it inside one object and hiding internal fields (`private`) behind public methods so callers can't corrupt internal state (putting medicine inside a capsule — encapsulate!).
- **Programming**: bundling data and functions operating on it inside one object and hiding internal fields (`private`) behind public methods so callers can't corrupt internal state (putting medicine inside a capsule — encapsulate!).
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Entry Point (AddressOfEntryPoint)
- **Aliases**: OEP (Original Entry Point), start address, WinMainCRTStartup, mainCRTStartup
- **Casual**: The place you walk into a building.
- **Programming**: First instruction of a program executed when the loader starts it.
- **RE / Low-level**: On Windows C/C++ programs with CRT, the PE entry point is `WinMainCRTStartup` or `mainCRTStartup` (which initializes CRT globals, runs constructors, then calls your `main`/`WinMain`). In **zero-CRT** programs like `genesis.exe` linked with `/NODEFAULTLIB` and `/ENTRY`, the entry point jumps directly to custom assembly (e.g. `start` in `genesis_main.asm`) with **no CRT initialization** — so you cannot use `malloc`, `printf`, or `strlen` unless your own code provides them!
- **Example**: `genesis.exe` uses zero-CRT entry via `genesis_main.asm` and only imports `KERNEL32.dll` (`dumpbin /imports` check).
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Escaping characters
- **Casual**: `\n` (newline, byte 10, NOT letters backslash+n inside string!), `\r` (carriage return, byte 13), `\t` (tab), `\\` (single backslash), `\"` (quote inside quote), `\0` (NUL terminator byte 0!). In Python raw strings `r"C:\new"` the `\n` is **two literal characters** not newline — very useful for Windows paths!
- **Programming**: `\n` (newline, byte 10, NOT letters backslash+n inside string!), `\r` (carriage return, byte 13), `\t` (tab), `\\` (single backslash), `\"` (quote inside quote), `\0` (NUL terminator byte 0!). In Python raw strings `r"C:\new"` the `\n` is **two literal characters** not newline — very useful for Windows paths!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Event
- **Casual**: something happened (`WM_PAINT` window needs redraw, `WM_CLOSE` user clicked X, `WM_LBUTTONDOWN` mouse left click, keyboard `WM_KEYDOWN`, `ReadDirectoryChangesW` file changed event!). In Win32, `CreateEventW` also creates a kernel **synchronization event object** (`SetEvent` / `ResetEvent` / `WaitForSingleObject` — manual-reset vs auto-reset events!) used by threads to signal each other to wake up — different from a UI event!
- **Programming**: something happened (`WM_PAINT` window needs redraw, `WM_CLOSE` user clicked X, `WM_LBUTTONDOWN` mouse left click, keyboard `WM_KEYDOWN`, `ReadDirectoryChangesW` file changed event!). In Win32, `CreateEventW` also creates a kernel **synchronization event object** (`SetEvent` / `ResetEvent` / `WaitForSingleObject` — manual-reset vs auto-reset events!) used by threads to signal each other to wake up — different from a UI event!
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Everyday physical actions
- **Casual**: *hook*, *patch*, *fork*, *branch*, *tree*, *push*, *pull*, *merge*, *rebase*, *cherry-pick*, *stash*, *tag*, *freeze*, *pin*, *lock*, *release*.
- **Programming**: *hook*, *patch*, *fork*, *branch*, *tree*, *push*, *pull*, *merge*, *rebase*, *cherry-pick*, *stash*, *tag*, *freeze*, *pin*, *lock*, *release*.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Eviction semantics in RAMF
- **Casual**: eviction drops **whole old versions** from the retained window. The current (newest) version still holds all its committed key-value pairs intact. If a *single* version's body exceeds `maxBytes`, `RAMF_Commit` rejects it with `GV3_CAPACITY` (`7`) so one oversized write cannot blow the size budget — protecting prior committed state!
- **Programming**: eviction drops **whole old versions** from the retained window. The current (newest) version still holds all its committed key-value pairs intact. If a *single* version's body exceeds `maxBytes`, `RAMF_Commit` rejects it with `GV3_CAPACITY` (`7`) so one oversized write cannot blow the size budget — protecting prior committed state!
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Exception Handling & SEH (Structured Exception Handling) vs C++ Exceptions
- **Aliases**: SEH, `__try`/`__except`, `EXCEPTION_POINTERS`, vectored exception handler (VEH), unhandled exception
- **Casual**: Exception = "an exception to the rule" (making an excuse for something not following normal rules).
- **Programming**: On Windows, **SEH** handles *hardware/OS-level* faults (access violations, integer divide by zero, breakpoints, single-step) and C++ runtime exceptions (MSVC C++ `throw` is implemented on top of Windows SEH using special C++ exception codes like `0xE06D7363`!). **Structured** refers to `__try { ... } __except (filter) { ... }` blocks compiled into `.pdata` unwind tables on x64. **VEH** (Vectored Exception Handlers, e.g. Genesis `ds001_veh.asm` and `"VEH diagnostics propagate faults"` in `GENESIS_RECEIPTS.json`) are callbacks registered in a global list invoked *before* normal `__try` frame handlers run.
- **RE / Low-level**: First-chance exception = exception *first* reported to the attached debugger before the debuggee's own exception handlers get a chance to handle it. Many programs handle first-chance exceptions internally and keep running fine (e.g., C++ `throw` caught by `try/catch`, or a custom fault handler). Second-chance exception (unhandled exception) = nobody handled it → debugger breaks, or without a debugger Windows terminates the process (and may write a crash dump).
- **Example**: Seeing `"Exception: 0xC0000005 ... Unhandled exception reporting ... Process exit-code reporting"` in your debugger report is the **debuggee** hitting an unhandled AV so we verify the debugger reports it faithfully!
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Exception Handling Flags (`/EHsc`, `/EHa`) in C++ Test Harnesses
- **Aliases**: `/EHsc`, SEH, C++ exceptions
- **Casual**: EH is "eh?" — Canadian interjection.
- **Programming**: MSVC flag telling the C++ compiler to enable C++ `try`/`catch` exception handling with stack unwinding (`/EHsc` = C++ exceptions only, `extern "C"` functions assumed not to throw). Pure C (`/TC`) doesn't use `/EHsc` at all.
- **Example**: Our `ramf_fg_tests.cpp` compiled with `/EHsc` and linked CRT (`std::vector`, `std::string`, `<thread>`), while the engine's `gv3_ramf.c` compiled `/TC` with **no** C++ exceptions — matching the project convention "all operations return structured results, never throw".
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### EXCLUDE_FROM_ALL
- **Aliases**: exclude from all, default build skip
- **Casual**: Excluded = left out of a group.
- **Programming**: CMake target flag preventing a target from being built when running a plain full build (`cmake --build build`), even though it **is** registered in CMake and **can** be built by explicitly asking for `--target <name>`.
- **Example**: `FG041` mentions `src/rawrxd_LSPServer.cpp` (LSP server) marked `EXCLUDE_FROM_ALL` — meaning default build misses it, and tests depending on its output will fail `LNK` or missing-executable unless explicitly built or included.
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### Expert (overview)
- **Aliases**: MoE expert, HX expert, RAMF expert
- **Casual**: A person with deep knowledge or skill in a particular area.
- **Programming**: A specialized component/module selected by a router (Mixture-of-Experts neural subnet, or a registered compute provider in RAMF/HexMag).
- **Example**: `RamfExpert { id=101, kind=1, caps=0x05, name="neural_q4" }` — a struct describing a compute provider that can be found by capability bitmask lookup.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Expert Registry, Capability Mask & Bitmask
- **Aliases**: expert registry, `RamfExpert`, `HX_EXPERT`, capability mask, bitmask
- **Casual**: Capability = ability to do something ("she has the capability to sing").
- **Programming**: **Bitwise operations** treat each bit of an integer independently as a `0` or `1` flag: - `|` (OR) sets bits: `caps = A | B` gives both capabilities. - `&` (AND) tests bits: `(e.caps & query_caps) == query_caps` checks whether `e` has **all** requested capability bits set (exact logic used by `RAMF_ExpertLookup`!). - `^` (XOR) flips bits where operands differ. - `~` (NOT) flips every bit. - `<<` and `>>` shift bits left or right (multiply or integer-divide by powers of 2).
- **Example**: If expert 1 has `caps = 0x05` (`0000 0101` binary = capabilities 0 and 2) and expert 2 has `caps = 0x0C` (`0000 1100` = capabilities 2 and 3): - Query `0x01` (`0001`) matches expert 1 only. - Query `0x04` (`0100`) matches **both** (`0x05 & 0x04 == 0x04` and `0x0C & 0x04 == 0x04`). - Query `0x80` (`10000000`) matches **none** (`found = 0`) — this exact trio of tests passed in our FG154 harness run.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Export Forwarder (Forwarder RVA)
- **Aliases**: forwarded export, forwarded export string
- **Casual**: A package forwarder mails boxes on to another address.
- **Programming**: In a DLL's export table, an export can point to a string like `"NTDLL.RtlAllocateHeap"` instead of code — telling the loader to redirect callers to a function in a different DLL (`ntdll.dll`).
- **RE / Low-level**: When inspecting exports of `kernel32.dll` with `dumpbin /exports`, many entries forward to `KernelBase` or `ntdll` — following the forwarder is how you find the actual implementing code.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Fact extraction (`CxFact`)
- **Casual**: facts extracted from sentences have `subj` (subject ID), `rel` (relation/attribute phrase ID), `obj` (value/object ID), `actor`, `dest` (destination for placement events), `kind` (`CXF_ATTR` attribute, `CXF_PLACE` placement event, `CXF_CODE` attribute-for-entity code), `page` (1-based page number it came from), `tok_index` (token position), and `turn`.
- **Programming**: facts extracted from sentences have `subj` (subject ID), `rel` (relation/attribute phrase ID), `obj` (value/object ID), `actor`, `dest` (destination for placement events), `kind` (`CXF_ATTR` attribute, `CXF_PLACE` placement event, `CXF_CODE` attribute-for-entity code), `page` (1-based page number it came from), `tok_index` (token position), and `turn`.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Fail-closed receipt rule
- **Casual**: Receipts must be **bound to the exact binary hash** they measured. If you edit code and rebuild `genesis.exe`, its SHA-256 changes — an old `1000/1000` receipt for `B014C043...` **cannot** be claimed for the new binary without running the exam again on the new hash!
- **Programming**: Receipts must be **bound to the exact binary hash** they measured. If you edit code and rebuild `genesis.exe`, its SHA-256 changes — an old `1000/1000` receipt for `B014C043...` **cannot** be claimed for the new binary without running the exam again on the new hash!
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### Fan-out / Fan-in
- **Casual**: one component spawning or calling many subcomponents (fan-out: 1 root agent delegating 10 tasks) vs gathering many results into one aggregator (fan-in). Also electrical engineering term for how many logic gate inputs one output can drive!
- **Programming**: one component spawning or calling many subcomponents (fan-out: 1 root agent delegating 10 tasks) vs gathering many results into one aggregator (fan-in). Also electrical engineering term for how many logic gate inputs one output can drive!
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Fault (overview)
- **Aliases**: page fault, access fault, fault handler
- **Casual**: A mistake or defect — "it was my fault."
- **Programming**: A CPU exception raised by an instruction accessing memory. Page faults (`0xC0000005` is access violation, actual x86 page fault vector is interrupt `#14`, `#PF`) are often handled transparently by the OS (demand paging); unhandled access faults terminate or debug-break the process.
- **Example**: Opening an 8 GB GGUF with memory-mapping (`mmap`) and only touching 2 GB causes millions of minor page faults — that is the OS doing its job loading pages on demand (FG064!), not a crash.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Fence, Semaphore, Event & Queue Synchronization
- **Aliases**: fence (`VkFence`), semaphore (`VkSemaphore`), `vkWaitForFences`, `VK_SUCCESS`
- **Casual**: A fence is a wooden or chain-link barrier around your yard! A semaphore is waving colored flags to signal ships.
- **Programming**: GPUs run **asynchronously** — `vkQueueSubmit` returns on the **CPU immediately** before the GPU has finished crunching! **Fences and semaphores** are synchronization objects used to make CPU and GPU wait correctly: - **Fence (`VkFence`)**: signals **CPU ↔ GPU**. CPU submits work then calls `vkWaitForFences(..., timeout)` to block until GPU finishes — fence status becomes **`VK_SUCCESS`** (Vulkan's enum value `0` meaning *no error*, **not** a numeric count!). FG089 explicitly checks fence `VK_SUCCESS`! - **Semaphore (`VkSemaphore`)**: signals **GPU ↔ GPU** work ordering (e.g., don't start compute pass 2 until compute pass 1's queue submission signals its semaphore).
- **Example**: Without waiting on a fence before reading GPU output memory, the CPU reads half-written garbage — a classic race condition causing wrong argmax results (`gpu=(4294967295,0)` or random numbers instead of `ref`).
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### File layout
- **Casual**: magic `"GGUF"`, version (`3` today), tensor count (`u64`), metadata KV count (`u64`), then metadata key-value pairs (`general.architecture`, `tokenizer.ggml.tokens`, `llama.context_length`, etc.), then tensor infos (name, dimensions, quant type enum, relative data offset), then aligned tensor data blobs.
- **Programming**: magic `"GGUF"`, version (`3` today), tensor count (`u64`), metadata KV count (`u64`), then metadata key-value pairs (`general.architecture`, `tokenizer.ggml.tokens`, `llama.context_length`, etc.), then tensor infos (name, dimensions, quant type enum, relative data offset), then aligned tensor data blobs.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### First-class citizen / First-class
- **Casual**: a feature supported natively throughout the language/system (e.g., functions being first-class values in Python vs C). Not airplane tickets!
- **Programming**: a feature supported natively throughout the language/system (e.g., functions being first-class values in Python vs C). Not airplane tickets!
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Fixture (overview)
- **Aliases**: test fixture, GGUF fixture, file fixture
- **Casual**: A person or thing that is a permanent part of a place (or a scheduled sports match).
- **Programming**: Fixed, known setup data, files, or state prepared before running tests so results are reproducible (e.g., a small known synthetic `.gguf` file, or a fixed source file with deliberate bugs for debugger tests like `source_debuggee.cpp`).
- **Example**: `F:\rawrxd\test_min_model.gguf` and `source_debuggee.cpp` are test fixtures. A tiny 1 KB `dummy.gguf` is a fixture for header-parsing tests — not a real neural network!
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Flag (overview)
- **Aliases**: flags, CLI flag, feature flag, RFLAGS, bit flag
- **Casual**: A piece of colored cloth attached to a pole as a symbol or signal.
- **Programming**: (a) Boolean on/off variable; (b) command-line option (`--ask`, `/O2`); (c) CPU `RFLAGS` register bits (`CF`, `ZF`, `SF`, `OF`, `DF`, `IF`); (d) one bit in a bitmask representing a capability.
- **Example**: `je label` in x86 assembly ("jump if equal") is shorthand for `JZ label` — it checks the **Zero Flag (`ZF`)** in `RFLAGS`!
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Flags
- **Casual**: `MODEL_WEIGHTS_RECONSTRUCTED=0` means we did **not** reconstruct or synthesize a full neural network's weight matrices. `WEIGHTS_MODIFIED=0` means we did not edit or fine-tune the neural network's weights (all Genesis progress was architectural, memory, routing, and code-synthesis logic — never training weights).
- **Programming**: `MODEL_WEIGHTS_RECONSTRUCTED=0` means we did **not** reconstruct or synthesize a full neural network's weight matrices. `WEIGHTS_MODIFIED=0` means we did not edit or fine-tune the neural network's weights (all Genesis progress was architectural, memory, routing, and code-synthesis logic — never training weights).
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Flags Register (RFLAGS) & Jcc
- **Aliases**: RFLAGS, EFLAGS, CF, ZF, SF, OF, DF, carry flag, zero flag, sign flag, overflow flag
- **Casual**: Flags are cloth banners on poles.
- **Programming**: Special bits in `RFLAGS` reflecting results of arithmetic/comparison instructions: `CF` (unsigned carry/borrow, bit 0), `PF` (parity), `ZF` (result == 0, bit 6), `SF` (sign bit set / negative, bit 7), `OF` (signed overflow, bit 11), `DF` (direction for string instructions `rep movsb` — forward when 0, backward when 1!), `TF` (Trap Flag, bit 8 — used by debuggers for single-stepping!).
- **RE / Low-level**: `CMP a, b` is internally just a subtraction `a - b` whose result is thrown away, keeping only the flags! `JE` / `JZ` jumps if `ZF=1`; `JB` (below, unsigned) jumps if `CF=1`; `JL` (less, signed) jumps if `SF != OF`; `JA` jumps if `CF=0 and ZF=0`. Reverse engineers reconstruct `if` statements from these `Jcc` branches.
- **Example**: Signed vs unsigned jump confusion is a classic C bug turned assembly mystery: `-1` compared with unsigned `<` behaves as a giant positive number (`0xFFFFFFFFFFFFFFFF`), so `JL` jumps while `JB` does not!
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Flight Recorder (Software Flight Recorder / Trace Buffer)
- **Aliases**: flight recorder, black box, ring trace buffer
- **Casual**: Airplane flight recorder — the famous orange "black box" recovered after a plane crash to see what happened in the last few minutes!
- **Programming**: A fixed-size in-memory circular log recording recent program events/operations (allocations, locks, commands, state transitions). When a crash occurs, the most recent N events are written to disk (`_flight.jsonl` in our `src/win32app/` folder is a real example!) — giving you the "last actions before the crash" without slowing down normal execution with full file logging.
- **Example**: `flight_recorder_smoke_test` is mapped to FG004 (crash minidump/capture) and FG136 (failure evidence capture) in `build_fg180_ledger.py` — and it passed in our CTest runs!
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Formal parameter vs actual argument
- **Casual**: formal parameter = `x` in definition; actual argument = `42` in call.
- **Programming**: formal parameter = `x` in definition; actual argument = `42` in call.
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Gate (overview)
- **Aliases**: FG gate, acceptance gate, logic gate
- **Casual**: A hinged barrier in a fence or wall.
- **Programming**: Either a digital logic gate (AND, OR, XOR, NAND) in hardware synthesis, or a named project acceptance requirement (`FG001`–`FG180`).
- **Example**: `FG151 — RAMF transactional write` is a project acceptance gate. In an `.asm` discussion of transistor logic, a gate is a logic gate.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Generator
- **Casual**: what build system CMake writes files for — Visual Studio 2022 (`MSBuild`) vs Ninja.
- **Programming**: what build system CMake writes files for — Visual Studio 2022 (`MSBuild`) vs Ninja.
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### GGUF (GPT-Generated Unified Format) & GGML
- **Aliases**: GGUF file, `.gguf`, GGML, ggml
- **Casual**: Sounds like someone gurgling soup ("gggg-uf").
- **Programming**: **GGML** is the tensor/math library (originally used by `llama.cpp`) that handles tensor operations, quantization formats, and CPU/GPU backends. **GGUF** is the binary **file format** designed to store models for GGML-based loaders. It superseded older GGML formats (`ggml`, `ggmf`, `ggjt`).
- **Example**: `F:\rawrxd\models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf` (668.8 MB) is a real quantized model. Many tiny files named `dummy.gguf`, `model.gguf`, `test_min_model.gguf` in the repo root are **synthetic test fixtures** for testing GGUF header/offset parsers, not real models. Also `FG_180_ACCEPTANCE_GATES.md` itself cites `phi3-mini-Q2_K.gguf` (1.5 GB present in our repo root!) as a positive test.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### GGUF Tensor Offsets & Tensor Inventory
- **Aliases**: tensor offsets, tensor list, tensor inventory
- **Casual**: Tensor = tense (`"I'm feeling tense!"`? No, same spelling but totally different!). Tensor in math/physics is a multi-dimensional array.
- **Programming**: A **tensor** is an N-dimensional array of numbers: a scalar is 0-D tensor, a vector is 1-D tensor, a matrix is 2-D tensor, weights in transformers are often 2-D (`[rows, cols]`) or 3-D (MoE expert stacks). - **Shape / dimensions (`ne`)**: sizes along each dimension (e.g. `[4096, 14336]`). - **Tensor offset**: byte position (aligned, typically to 32 bytes — `ALIGNMENT` in metadata) where a tensor's raw weight bytes start inside the data section of the `.gguf` file.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### GPU, VRAM, Compute vs Graphics Pipeline
- **Aliases**: GPU, graphics card, VRAM, GPU compute, GPGPU
- **Casual**: GPU = Graphics Processing Unit (the video card). VRAM = video memory on the graphics card.
- **Programming**: A GPU is a processor built to run thousands of tiny arithmetic operations simultaneously. While originally built to draw triangles in games, modern **GPGPU** (General-Purpose computing on GPU) uses GPUs for AI matrix multiplication and data crunching via compute pipelines without drawing a single pixel.
- **Example**: "Resident on GPU" means weights/KV pages live inside **VRAM**, not system RAM (`FG085 — GPU memory residency measurement`).
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Graph / GC reachability
- **Casual**: starting from a set of root pointers, can you follow pointers to reach object X? **Reachability analysis** in garbage collection marks objects reachable from roots and frees **unreachable** ones (unreachable = garbage because no pointer can ever find them again!).
- **Programming**: starting from a set of root pointers, can you follow pointers to reach object X? **Reachability analysis** in garbage collection marks objects reachable from roots and frees **unreachable** ones (unreachable = garbage because no pointer can ever find them again!).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Green
- **Casual**: tests/builds are passing; good status (`tests are green`, `build is green`). Casual opposite of red in traffic lights.
- **Programming**: tests/builds are passing; good status (`tests are green`, `build is green`). Casual opposite of red in traffic lights.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Grounded / Grounding
- **Casual**: every claim or answer is backed by verifiable facts retrieved from context/tools (`context_grounded`, `GROUNDED`). An ungrounded answer is one made up without source backing.
- **Programming**: every claim or answer is backed by verifiable facts retrieved from context/tools (`context_grounded`, `GROUNDED`). An ungrounded answer is one made up without source backing.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Guardrails / Safety rails
- **Casual**: rules, policies, and code constraints restricting what an AI agent can do (no external network in offline mode, no force-push to `main`, no modifying frozen files).
- **Programming**: rules, policies, and code constraints restricting what an AI agent can do (no external network in offline mode, no force-push to `main`, no modifying frozen files).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Hallucination
- **Casual**: confident but false output (inventing non-existent file paths like `src/rawrxd_core.c` when only `src/win32app/Win32IDE_Core.cpp` exists!). Even audit files can contain hallucinated source paths — that's why our audit verifies **on-disk file existence** with tools instead of trusting cited paths!
- **Programming**: confident but false output (inventing non-existent file paths like `src/rawrxd_core.c` when only `src/win32app/Win32IDE_Core.cpp` exists!). Even audit files can contain hallucinated source paths — that's why our audit verifies **on-disk file existence** with tools instead of trusting cited paths!
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Handle (Windows HANDLE)
- **Aliases**: HANDLE, HWND, HMODULE, file handle, process handle
- **Casual**: The part of a cup or hammer you grip with your hand.
- **Programming**: An opaque integer/cookie returned by the OS (`HANDLE` from `CreateFileW`, `OpenProcess`, `CreateMutexW`) that you pass back to OS APIs to refer to an underlying kernel object without touching its internal memory directly.
- **Example**: `HANDLE h = CreateFileW(...)` returns a file handle. It is **not** a pointer you can dereference, and **not** the same type as `HWND` (window handle, used by `FindWindow`) or `HMODULE` (loaded DLL base address handle, also equal to `GetModuleHandle` result!). Leaking handles means never calling `CloseHandle`, which grows a process's handle table over a workday (FG009!).
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Handler / Event handler
- **Casual**: function written to process an event (e.g., `case WM_CLOSE: ...` inside `WndProc` window procedure!).
- **Programming**: function written to process an event (e.g., `case WM_CLOSE: ...` inside `WndProc` window procedure!).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Handoff / Handing off
- **Casual**: passing a task or summary from one agent/session to another agent (e.g., `HANDOFF_TO_AGENT != DONE` — handing work to another agent is **not** the same as finishing the work!).
- **Programming**: passing a task or summary from one agent/session to another agent (e.g., `HANDOFF_TO_AGENT != DONE` — handing work to another agent is **not** the same as finishing the work!).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Hang vs Freeze vs Deadlock vs Livelock vs Starvation
- **Aliases**: hang, UI freeze, deadlock, livelock, lock contention, spin hang
- **Casual**: Hang = hanging clothes on a line or a person hanging out with friends! Freeze = turning liquid into ice. Deadlock = lock that can't turn.
- **Programming**: - **Hang / Freeze (UI hang)**: the program stops responding (UI message loop stops processing window messages — Windows title bar shows *"(Not Responding)"*). - **Deadlock**: two or more threads each hold a lock and wait forever for a lock held by the other (Thread A holds lock 1, wants lock 2; Thread B holds lock 2, wants lock 1). Neither can ever proceed — permanent! - **Livelock**: threads keep changing state and doing busy work (retrying, stepping back) but make **zero forward progress** — like two people politely stepping left then right in a hallway blocking each other endlessly. - **Starvation**: a thread waits forever for CPU time or a lock because other threads always cut in line (not blocked by logic, just never scheduled/given the lock). - **Lock contention**: multiple threads frequently waiting on the same lock — slows things down without a full deadlock.
- **Example**: Earlier in our session, scripts appeared to "hang" on turn 1,024 — it turned out to be a **pipeline deadlock between Python `subprocess` pipe buffers and grandchild handles** (and shared terminal `^C`), not a deadlock in Genesis's mutexes: re-running the exact same script alone finished in ~2 seconds! Distinguishing *tooling pipe hang* from *application deadlock* saved huge debugging time.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Hardcoded
- **Casual**: writing fixed values (like `C:/Users/Garrett/...` or `limit 64`) directly into source code instead of computing them dynamically or reading them from config/environment (`FG006 — Portable path handling` fights hardcoded paths; `M.limit` was hardcoded to `64` and fixed to read `session_max_turns`).
- **Programming**: writing fixed values (like `C:/Users/Garrett/...` or `limit 64`) directly into source code instead of computing them dynamically or reading them from config/environment (`FG006 — Portable path handling` fights hardcoded paths; `M.limit` was hardcoded to `64` and fixed to read `session_max_turns`).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Harness (overview)
- **Aliases**: test harness, acceptance harness, soak harness
- **Casual**: Straps put on a horse to attach it to a cart, or a climbing safety harness.
- **Programming**: The outer scaffolding program that launches the code under test, feeds inputs, captures outputs, applies timeouts, and records pass/fail results (e.g., `run_genesis.py`, `ctest`, `ctx_gates_v2.py`).
- **Example**: `run_genesis.py` is the GTI harness: it decides *how* to call `genesis.exe` (`--learn`, `--load --ask`, fallback to `--mind ... ask`) and extracts `final_answer` or `answer`. The harness is not the model itself — changing harness fallback rules changes measured scores!
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Hash Chain vs Linked List vs Blockchain
- **Aliases**: hash chain, chained digest, audit hash chain, chain anchor
- **Casual**: A chain made of metal links, or a blockchain like Bitcoin.
- **Programming**: A hash chain is a sequence of records where each record's `chain` value is `SHA256(previous_chain || current_record_fields)`. - If someone secretly alters **any byte** in an earlier audit record (say changes `actor` from `"alice"` to `"eve"` or changes a timestamp), then recomputing SHA-256 produces a **different `chain` digest**, which **breaks the `chain` of every following record**! - Because every link depends on all previous links, you cannot edit history in place without rewriting **all subsequent hashes** (and breaking the overall file SHA-256 too).
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Hash function
- **Casual**: deterministic mathematical function turning a string/key into a number (`chash` in `gv3_context.c` is FNV-1a hash multiplying by `16777619u` after XORing each byte!). Same input always → same hash number.
- **Programming**: deterministic mathematical function turning a string/key into a number (`chash` in `gv3_context.c` is FNV-1a hash multiplying by `16777619u` after XORing each byte!). Same input always → same hash number.
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Hash table / hash map
- **Casual**: array of `size` slots (`buckets`) where `index = hash(key) & (size - 1)` (using bitmask `& (size-1)` instead of `% size` is fast when `size` is a power of two!). `O(1)` average lookup time.
- **Programming**: array of `size` slots (`buckets`) where `index = hash(key) & (size - 1)` (using bitmask `& (size-1)` instead of `% size` is fast when `size` is a power of two!). `O(1)` average lookup time.
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Heap #1 — Dynamic Memory Pool
- **Casual**: where `malloc`/`new`/`VirtualAlloc` memory is allocated (opposite of the call stack).
- **Programming**: where `malloc`/`new`/`VirtualAlloc` memory is allocated (opposite of the call stack).
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Heap #2 — Binary Heap Data Structure
- **Casual**: a binary tree stored in an array with the **heap property** — in a *max-heap*, every parent node is ≥ its children so the **maximum element is always at the root** in $O(1)$ time (`std::priority_queue` uses this!). A min-heap has the minimum at the root. Has nothing to do with `malloc` memory!
- **Programming**: a binary tree stored in an array with the **heap property** — in a *max-heap*, every parent node is ≥ its children so the **maximum element is always at the root** in $O(1)$ time (`std::priority_queue` uses this!). A min-heap has the minimum at the root. Has nothing to do with `malloc` memory!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Heap #3 — Heapdump (`.hprof` / memory dump)
- **Casual**: file dump of heap contents for diagnosing memory leaks.
- **Programming**: file dump of heap contents for diagnosing memory leaks.
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Heavyweight / Lightweight
- **Casual**: slow, resource-hungry process vs fast, small process (e.g., starting a new process in Windows is heavyweight compared to creating a thread inside an existing process; creating a thread is heavyweight compared to calling a C function).
- **Programming**: slow, resource-hungry process vs fast, small process (e.g., starting a new process in Windows is heavyweight compared to creating a thread inside an existing process; creating a thread is heavyweight compared to calling a C function).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Holding / HELD
- **Casual**: intentionally not releasing yet (`RELEASE=HELD`, `APPLY_HELD`). Keep a gate held when safety/quality evidence isn't complete.
- **Programming**: intentionally not releasing yet (`RELEASE=HELD`, `APPLY_HELD`). Keep a gate held when safety/quality evidence isn't complete.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Holdout / Held-Out Set vs Training Examples
- **Aliases**: holdout, held-out test set, train/test split, leakage
- **Casual**: Hold out = hold something back in your pocket; Leakage = water leaking through a roof!
- **Programming**: Training/fitting examples (`train`) are examples a program is allowed to learn patterns from. A **holdout set** (`test`) is a separate set of problems **never** shown during learning — used to test whether the program **generalized** (learned the real rule) rather than **memorized** the answers.
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### Hook, Detour, Hotpatch vs Weight Hotpatch
- **Aliases**: API hook, inline hook, detour, hotpatch, live hotpatching
- **Casual**: Hook = a curved piece of metal for hanging coats; Patch = a piece of cloth sewn over a hole in jeans!
- **Programming**: Intercepting or modifying software behavior at runtime without recompiling/restarting the whole program. In RawrXD there are two very different things called "hotpatching": 1. **Code/memory/binary hotpatching** (`model_memory_hotpatch`, `byte_level_hotpatcher`, `unified_hotpatch_manager`): modifying bytes in RAM or files, hooking calls, patching tensors in memory. 2. **GGUF model tensor hotpatching**: modifying actual model weight values or runtime parameter values (like temperature) in a loaded model.
- **RE / Low-level**: Patching 5 bytes in a function's first instruction with `E9 <rel32>` (x86-64 unconditional near `JMP` relative 32-bit offset) redirects execution — but relative jumps only reach ±2 GB from the current instruction! Jumping further needs a 14-byte absolute jump stub (`FF 25 ...` or `mov rax, addr; jmp rax`).
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Hot vs Cold (Data, Pages, Paths, Start, Cache)
- **Aliases**: hot path, cold path, hot start, cold start, hot cache, cold cache, hot swap
- **Casual**: Hot = burning heat, popular ("a hot new trend"), or stolen goods! Cold = freezing temperature, unfriendly ("cold shoulder"), or a virus ("catching a cold").
- **Programming**: - **Hot path**: code executed extremely frequently in performance-critical loops (every token generated, inner loop of matrix multiply) — optimizing the hot path gives big speedups, optimizing rare error paths does little. - **Cold path**: rarely executed code (startup initialization, error handling) — fine if slower. - **Hot cache**: data already in fast memory (CPU cache, RAM pages, KV cache) so next access is instant. - **Cold cache**: data not yet in fast cache — must be fetched from slow storage (first read after launch takes disk/page-fault time). **Cache warming** = loading frequently used data into cache before timing benchmarks! - **Cold start (FG141 — Genesis cold start / restoration)**: starting a **brand-new process** from scratch (nothing in process RAM) and restoring learned knowledge from persisted disk storage (`--load state.ramf`), then verifying recall works. Contrast with **warm restart** (keeping session/memory cached). - **Hot-swap / Hot-swap / Hot reload (FG065)**: replacing a model/config/module in a **running** process without restarting it (`FG065 — Model hot-swap / reload without restart`).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Hotpatch vs Cold Patch vs Recompile
- **Aliases**: hotpatching, live patching, cold patching
- **Casual**: Hot = high temperature; cold = low temperature.
- **Programming**: **Hotpatch** = modifying code/data of a **currently running** process in memory (no restart). **Cold patch** = modifying the `.exe`/`.dll` file on disk while the program is not running (takes effect next launch). **Recompile** = changing source code and rebuilding a new binary.
- **Example**: RawrXD's three-layer hotpatching system operates live (memory layer, byte level, server layer). Note that hotpatching a file on disk while a program is running on Windows usually fails because Windows locks running `.exe` files against write access (`ERROR_SHARING_VIOLATION`)!
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### How to decode `0xC0000005` parameters
- **Casual**: Windows records an `EXCEPTION_RECORD` with `ExceptionInformation`:
- **Programming**: Windows records an `EXCEPTION_RECORD` with `ExceptionInformation`:
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### IAT (Import Address Table)
- **Aliases**: import address table, import thunk table, thunk array
- **Casual**: Sounds like a table you put food on.
- **Programming**: Runtime array of function pointers inside a PE module, filled by the Windows loader with actual addresses of imported DLL functions.
- **RE / Low-level**: Calling `CreateFileW` from C code compiles into `call QWORD PTR [rip + IAT_slot]` (an **indirect call** through the IAT). Reverse engineers and hotpatchers love IAT entries because overwriting one pointer in the IAT redirects **every** call in that module to a hooked function without modifying `.text` code bytes!
- **Example**: An IAT hook replacing a pointer to `ReadFile` can log or modify reads performed by the IDE.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Idempotent vs Deterministic vs Pure Function
- **Aliases**: idempotent, idempotency, deterministic, pure function
- **Casual**: Idempotent sounds like a spell from Harry Potter! ("Idempotus!") Deterministic sounds like fate/philosophy.
- **Programming**: - **Idempotent**: doing the operation **multiple times** has the **exact same effect** as doing it **once**. Example: `git checkout branch` is idempotent (running it twice leaves you on `branch`); setting volume to `50` is idempotent; turning volume **up** by 10 is **NOT** idempotent (`50 → 60 → 70`!). Clicking a "pay $10" button twice accidentally must not charge twice — payment APIs use **idempotency keys**. - **Deterministic**: given the same input, it always produces the **same output** — determinism is about *outputs matching*, idempotency is about *repeating side effects*. A function that appends `"hello"` to a file is deterministic (same append happens every run) **but not idempotent** (running twice appends twice!). - **Pure function**: output depends **only** on its input arguments (no global state, no file I/O, no time/rand reads, no side effects) — pure functions are always deterministic and side-effect-free. E.g., `add(a, b) = a + b` is pure; `getCurrentTime()` is not pure.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Idiom / Idiomatic
- **Casual**: In English, an idiom is a phrase whose meaning isn't obvious from literal words ("it's raining cats and dogs" — cats and dogs are not falling from the sky! That's an idiom!). In programming, **idiomatic code** means "code written the natural, conventional way in that language" (`xor eax, eax` is the idiomatic assembly idiom for zeroing EAX; `for (size_t i = 0; i < n; ++i)` is idiomatic C loop — `idiomatic` in programming has nothing to do with literal-vs-metaphor speech!).
- **Programming**: In English, an idiom is a phrase whose meaning isn't obvious from literal words ("it's raining cats and dogs" — cats and dogs are not falling from the sky! That's an idiom!). In programming, **idiomatic code** means "code written the natural, conventional way in that language" (`xor eax, eax` is the idiomatic assembly idiom for zeroing EAX; `for (size_t i = 0; i < n; ++i)` is idiomatic C loop — `idiomatic` in programming has nothing to do with literal-vs-metaphor speech!).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Import Library (.lib) vs Static Library (.lib)
- **Aliases**: `.lib` file, import lib, static lib
- **Casual**: Library = a building full of books.
- **Programming**: **Both** static libraries and import libraries use the `.lib` extension! A **static library** (like `rawrxd_genesis_v3.lib`) contains actual compiled machine code (`.obj` members) that gets copied into your `.exe`. An **import library** (like `kernel32.lib` or `user32.lib`) contains **no real function code** — only stubs and a table telling the linker "this symbol lives in `kernel32.dll` at runtime; fill in an IAT entry."
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Import vs Export
- **Aliases**: imported symbol, exported symbol, DLL import, DLL export
- **Casual**: Import = bringing goods into a country from abroad; Export = sending goods out of a country.
- **Programming**: Exporting = making a function or variable inside your module callable from outside; Importing = declaring you need a function/variable provided by another module.
- **RE / Low-level**: An `.exe` imports `CreateFileW` from `kernel32.dll` — the `.exe` only has a placeholder pointer in its **IAT** filled in by the Windows loader at startup. A `.dll` **exports** functions by name (or by ordinal number) in its **EAT** (Export Address Table). Tools like `dumpbin /imports` list what DLLs and functions a binary needs; `dumpbin /exports` lists what a DLL provides.
- **Example**: Our `genesis.exe` import verification checks `dumpbin /imports` to prove it imports **only `KERNEL32.dll`** and zero `MSVCRT.dll`/`api-ms-win-crt-*` functions (`NATIVE_DEPENDENCY_VERIFIED=1`).
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Important
- **Casual**: `genesis` here is the **name of a Git remote pointing to the GenesisAI repo**, NOT the Genesis engine binary! `git push genesis codex/genesis-native-push` pushes the branch to the `GenesisAI` GitHub repo, while `git push origin codex/genesis-native-push` pushes to `RawrXD`.
- **Programming**: `genesis` here is the **name of a Git remote pointing to the GenesisAI repo**, NOT the Genesis engine binary! `git push genesis codex/genesis-native-push` pushes the branch to the `GenesisAI` GitHub repo, while `git push origin codex/genesis-native-push` pushes to `RawrXD`.
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### In our context verification (`CTX014`)
- **Casual**: "RULER-style" means independently generated random entity IDs, random colors, random vault IDs (`Zorvak48210` placed Artifact in `Vault719`, color `cobalt`) scattered 2,500 noise tokens apart across ~60K tokens so the engine cannot memorize test answers from training fixtures — it must actually index and recall real runtime context.
- **Programming**: "RULER-style" means independently generated random entity IDs, random colors, random vault IDs (`Zorvak48210` placed Artifact in `Vault719`, color `cobalt`) scattered 2,500 noise tokens apart across ~60K tokens so the engine cannot memorize test answers from training fixtures — it must actually index and recall real runtime context.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Incremental Build
- **Aliases**: incremental linking, incremental compilation
- **Casual**: Increment = an increase by a small step.
- **Programming**: Build system checks file modification timestamps and dependency graphs — if you edit only `gv3_context.c`, only that `.c` file recompiles (plus relinking affected binaries); files you didn't touch are reused. **Fresh/clean build** = starting with an empty build folder so nothing is reused (`FG059`).
- **Example**: Our `parity_verify` build of `genesis` rebuilt `gv3_cli.c`, `gv3_context.c`, `gv3_mind.c` in ~8 seconds because MSBuild did an incremental build of unchanged dependencies.
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### Incremental Indexing & Re-parsing Tail Pages
- **Aliases**: incremental indexing, `GENESIS_INCREMENTAL_INDEXING=1`, append vs reset
- **Casual**: Increment = small increase; Reset = starting from zero.
- **Programming**: **Incremental indexing** means processing **only new/changed text** instead of rebuilding the entire index from scratch on every append (`context-append`). In `gv3_context.c`: - `context-load` (`reset = 1`) clears existing pages/facts and parses fresh. - `context-append` (`reset = 0`) re-parses **only the last open page plus any newly created pages** (`start_pi = c->npages - 1`), because new text appended to an open page can complete a sentence or cross a page boundary. - **Critical implementation detail**: when appending to an existing tail page after a process restart, its `ram_text` pointer is NULL (non-resident) — you **must call `page_load_text`** before copying old `ram_text` into a larger buffer, otherwise you overwrite bytes past offset `p->bytes` without loading the old bytes from disk! (This was a real bug we found and fixed — forgetting it erased all facts stored on earlier pages!)
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Index (overview)
- **Aliases**: idx, array index, git index, inverted index, database index
- **Casual**: The alphabetical list of topics at the back of a book telling you which page each topic is on.
- **Programming**: (a) Integer position in an array (`arr[i]`); (b) Git's staging area file (`.git/index`) listing files queued for the next commit; (c) data structure mapping words/tokens to locations for fast search (inverted index in `CompactPosting`).
- **Example**: `token_to_id_` + `postings_` in `CompactPosting.cpp` is a search index; `.git/index` is what `git add` writes to before `git commit`.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Index vs Pointer vs Offset
- **Aliases**: index, pointer, offset, RVA
- **Casual**: An index is a book index, a pointer is a person pointing a finger, an offset is "offsetting" a cost.
- **Programming**: Pointer = memory address variable (e.g. `char *p`); Offset = relative distance in bytes from a base address (e.g. `p[12]` has offset 12 from `p`); Index = integer position in elements (`arr[3]` is element 3, which is `3 * sizeof(elem)` bytes offset from `arr`).
- **Example**: If `sizeof(CxFact) == 48` bytes, then `c->facts[2]` (index 2) is at **byte offset `2 * 48 = 96`** from `c->facts` (pointer). Confusing element index with byte offset is a classic source of memory bugs!
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Interface
- **Casual**: Casual = face-to-face meeting ("inter-face") or user interface screen.
- **Programming**: Casual = face-to-face meeting ("inter-face") or user interface screen.
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Invariant
- **Casual**: condition that remains **true at all times** while an object is in a stable state (e.g., RAMF file invariant: `h->nVersions <= h->maxVersions`, `auditSeq` matches chain, `sum` matches SHA-256 — every atomic publish maintains all invariants so no external observer sees a broken file!). Also loop invariant: condition true before and after each iteration of a loop (used to prove loops correct).
- **Programming**: condition that remains **true at all times** while an object is in a stable state (e.g., RAMF file invariant: `h->nVersions <= h->maxVersions`, `auditSeq` matches chain, `sum` matches SHA-256 — every atomic publish maintains all invariants so no external observer sees a broken file!). Also loop invariant: condition true before and after each iteration of a loop (used to prove loops correct).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Kernel (overview)
- **Aliases**: kernel mode, compute kernel, math kernel, OS kernel
- **Casual**: The inner softer part of a nut or seed, or the edible center of corn on the cob.
- **Programming**: (a) Privileged core of an OS running in Ring 0; (b) small parallel math function run on GPU/SIMD; (c) small convolution matrix in image processing.
- **Example**: Windows kernel (`ntoskrnl.exe`) is why ring-0 drivers can crash the whole machine (BSOD), while a Vulkan compute kernel (`quant_dot.spv`) runs in user-mode GPU compute queues.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### KV Cache (Key-Value Cache) & Residency
- **Aliases**: KV cache, `KVCache`, persistent KV, KV capacity, KV residency
- **Casual**: KV is just initials K and V ("Key-Value"). Residency = where a doctor lives during residency training, or where a diplomat resides.
- **Programming**: During autoregressive generation, token 500's attention needs to "look back" at keys and values computed for tokens `0..499`. Without caching, the model would recompute keys and values for all 499 previous tokens **at every new token** — $O(N^2)$ total work. A **KV cache** stores the **Key matrix and Value matrix** for every token already processed in each transformer layer, so generating token 500 only computes Key/Value for **1 new token** and reuses cached ones!
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Land / Landing a change
- **Casual**: merging/committing a pull request into the main codebase (`landing the context fix`). Casual: airplane landing!
- **Programming**: merging/committing a pull request into the main codebase (`landing the context fix`). Casual: airplane landing!
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Law & diplomacy
- **Casual**: *authority*, *policy*, *contract*, *promise*, *guarantee*, *grant*, *revoke*, *lease*, *scope*, *jurisdiction* (namespace!).
- **Programming**: *authority*, *policy*, *contract*, *promise*, *guarantee*, *grant*, *revoke*, *lease*, *scope*, *jurisdiction* (namespace!).
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Leak (overview)
- **Aliases**: memory leak, handle leak, resource leak, abstraction leak
- **Casual**: Water dripping through a hole in a pipe, or secret information leaked to journalists.
- **Programming**: Allocating or opening a resource (memory, file handle, mutex, GPU allocation, GDI brush) and losing all references to it without releasing it — so it can never be freed until the process exits. Metaphorically, "leaky abstraction" = a high-level API that exposes low-level complexity it was supposed to hide.
- **Example**: `FG009 — Resource leak absence over a workday simulation` checks that handle count and RSS do not grow progressively over 100 open/edit/generate cycles.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### LGTM
- **Aliases**: lgtm, shipit
- **Casual**: Letters L-G-T-M.
- **Programming**: Code review shorthand for **"Looks Good To Me"** — reviewer approves change. Note: LGTM is *human review approval*, not test pass evidence (certification law requires tests, not LGTM alone!).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Lifecycle
- **Casual**: birth-to-death stages of an object/process/session (initialize → run → pause/save → destroy/cleanup). FG001 and `ide_lifecycle` test process lifecycle and graceful shutdown.
- **Programming**: birth-to-death stages of an object/process/session (initialize → run → pause/save → destroy/cleanup). FG001 and `ide_lifecycle` test process lifecycle and graceful shutdown.
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Lifetime vs Scope
- **Aliases**: storage duration, lifetime, lexical scope
- **Casual**: Lifetime = how long a person lives; Scope = how far you can see.
- **Programming**: **Scope** = where a *name* is visible in source code. **Lifetime** = how long the *memory storage* for that variable is actually alive and valid. A local variable's lifetime ends when its function returns even if you have a pointer to its address — using that pointer afterwards is a **use-after-return / dangling pointer** bug!
- **Example**: `int *bad(void) { int x = 5; return &x; }` — `x`'s name is scoped to `bad`, its lifetime ends at `return`, and dereferencing the returned pointer is undefined behavior.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Linked List
- **Casual**: nodes where each node stores data plus a **pointer** to the next node (`next` — in `gv3_context.c` you literally saw `w->next = c->vh[b]` for chaining collided hash entries!). You cannot jump straight to item 500 by index; you start at head and follow `next` 500 times — an $O(n)$ walk!
- **Programming**: nodes where each node stores data plus a **pointer** to the next node (`next` — in `gv3_context.c` you literally saw `w->next = c->vh[b]` for chaining collided hash entries!). You cannot jump straight to item 500 by index; you start at head and follow `next` 500 times — an $O(n)$ walk!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Linker vs Loader (Dynamic Linker)
- **Aliases**: link.exe, linker, loader, Windows loader
- **Casual**: A link is a piece of a chain, or a link on a web page.
- **Programming**: **Linker** (`link.exe`) runs at **build time** on your machine — combines `.obj` files and `.lib` libraries into a single `.exe` or `.dll` on disk. **Loader** (Windows OS loader, `ntdll.dll` Ldr) runs at **program launch time** on the user's machine — maps the `.exe` and its required `.dll`s into memory, resolves IAT addresses, applies relocations, and jumps to the entry point.
- **Example**: A binary can **link** successfully (`genesis.exe` built!) and still fail to **load** on another PC because a required `.dll` is missing (`0xC0000135` DLL not found) — `LINK_PASS != RUNTIME_REACHED`.
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### Listener
- **Casual**: an object registered to listen/subscribe for specific events (Observer pattern — one publisher event notifies many subscribed listeners, like `WM_SETTINGCHANGE` broadcast).
- **Programming**: an object registered to listen/subscribe for specific events (Observer pattern — one publisher event notifies many subscribed listeners, like `WM_SETTINGCHANGE` broadcast).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Locals, Autos, Globals, Immediate Window
- **Aliases**: locals window, locals inspection
- **Casual**: "Locals" in a pub means the regular customers who live nearby.
- **Programming**: **Locals** = variables declared inside the current function (`x`, `pt`, `ratio` in `main` or `crash`). **Globals** = variables with file or program-wide lifetime (`g_total`). **Autos** = variables near the current source line that the debugger guesses are relevant.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Lock (overview)
- **Aliases**: mutex, spinlock, file lock, pinned lock, deadlock
- **Casual**: A metal device on a door opened with a key.
- **Programming**: Synchronization primitive ensuring only one thread (or process, for named mutexes) enters a protected critical section at a time; or an OS-enforced restriction on modifying an open file.
- **Example**: `RAMF` uses a Windows named mutex `Global\RawrXD.RAMF.<sha256>` so two processes cannot overwrite the same store at the same time.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Logits vs Probabilities
- **Aliases**: logits, log-odds, logits head, `top_logits`
- **Casual**: "Logit" sounds like a small log on a fire.
- **Programming**: **Logits** are the **raw, unnormalized scores** output by the last layer of a neural network — one number per vocabulary token (e.g. vocab of 32,000 tokens → 32,000 logit numbers). They can be negative, greater than 1, or zero.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Magic
- **Casual**: code that works in a way the reader cannot understand without tracing lots of hidden machinery ("framework magic"). Also "magic numbers/bytes" (page 02). Never confuse "magic" (metaphor for unexplained automation) with literal magic spells!
- **Programming**: code that works in a way the reader cannot understand without tracing lots of hidden machinery ("framework magic"). Also "magic numbers/bytes" (page 02). Never confuse "magic" (metaphor for unexplained automation) with literal magic spells!
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Magic Number / Magic Bytes
- **Aliases**: magic, magic constant, file signature, magic header
- **Casual**: A special magical number in folklore; or doing magic tricks.
- **Programming**: (a) An unexplained hardcoded constant in code that nobody knows the reason for ("magic number" — considered bad style unless named); (b) specific fixed bytes at the start of a file identifying its format.
- **Example**: `0x31544C4156464D52` (ASCII `"RMVLT1"` in little-endian — magic for `gv3_ramf.c` store files) and `0x43435847` (`"GXXC"` for `.cxi` context indexes) and `"GGUF"` at the start of `.gguf` files are **format magic bytes** so the loader immediately knows what kind of file it is opening.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Map / Dictionary
- **Casual**: key → value lookup table (`key → value`). In C++, `std::map` is sorted by key (tree-based); `std::unordered_map` is a hash table (`token_to_id_` in `CompactPosting` is an `unordered_map<string, uint32_t>`). In Python, `dict` is a hash map (`d["answer"]`).
- **Programming**: key → value lookup table (`key → value`). In C++, `std::map` is sorted by key (tree-based); `std::unordered_map` is a hash table (`token_to_id_` in `CompactPosting` is an `unordered_map<string, uint32_t>`). In Python, `dict` is a hash map (`d["answer"]`).
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Memory View & Unreadable Memory Handling
- **Aliases**: memory window, hex dump, `ReadProcessMemory`, unreadable memory
- **Casual**: Memory = what you remember from childhood!
- **Programming**: Inspecting raw bytes at a memory address in the target process (`0x48 0x89 0x5C ...` in hex, or characters/numbers interpreted from those bytes). **Unreadable memory** = pages not committed or marked `PAGE_NOACCESS` — trying to read them via `ReadProcessMemory` fails cleanly with an error instead of crashing the *debugger*!
- **Example**: FG095 (`source_debug_memory`) explicitly tests both positive (read known address → expected bytes) and negative (read invalid address → error, **no debugger crash**).
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Memory-Mapped I/O (mmap / `CreateFileMapping` / `MapViewOfFile`) vs File Read (`ReadFile`)
- **Aliases**: mmap, memory mapping, file mapping, MMF (memory-mapped file)
- **Casual**: Mapping = drawing a map of streets; MMF sounds like a sound you make eating chocolate ("mmf!").
- **Programming**: **Memory-mapped file (MMF)** lets a program treat a file on disk *as if it were an array of bytes in RAM* — you read `ptr[i]` in C instead of calling `ReadFile` into a buffer. The OS **demand-pages** data into RAM only for the parts you actually touch (and can evict clean pages from RAM back to disk under memory pressure).
- **Example**: `src/rawrxd_state_mmf.cpp` and `rawrxd_state_mmf` references in FG008/FG152/FG153 refer to shared memory-mapped files — **not** `gv3_ramf.c` (which reads whole file images under a mutex and atomically replaces via `gv_replace`).
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Merge, Rebase, Cherry-Pick, Conflict & Fast-Forward
- **Aliases**: merge, merge conflict, rebase, cherry-pick, fast-forward (ff)
- **Casual**: - Merge = merging into highway traffic. - Rebase = (sounds like "re-basing" a baseball diamond or rebasing a recipe!). - Cherry-pick = picking the ripest cherries off a tree; Cherry-picking in daily life also means selecting only convenient evidence ("cherry-picking the results")! - Conflict = an argument or fight. - Fast-forward = pressing `>>` on a video player to skip ahead quickly.
- **Programming**: - **Merge**: combine two branches' histories into a merge commit (or update current branch with another branch). - **Merge conflict**: two branches edited the same lines of the same file differently — Git cannot guess which to keep, so it marks the file with conflict markers (`<<<<<<< HEAD`, `=======`, `>>>>>>> branch`) and pauses until you resolve it (`FG105 — Merge / conflict detection`!). - **Rebase**: replay your branch's commits onto a different base commit, creating **new** commit hashes (linear history — rewriting history, never rebase commits already pushed and shared without care). - **Cherry-pick**: take one specific commit from branch A and apply its changes as a new commit onto branch B without merging all of branch A. (Figurative warning: "cherry-picking evidence" in an audit means citing only passing results while ignoring failures — academically dishonest!) - **Fast-forward**: when the target branch's commits are a strict prefix of yours (nobody else added commits), Git simply moves the branch pointer forward — no merge commit needed. Non-fast-forward push rejection (`! [rejected] main -> main (non-fast-forward)`) means the remote has commits you don't have locally — pull/merge/rebase first, never force-push blindly.
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### Military & aviation
- **Casual**: *kernel*, *shell*, *driver*, *target*, *payload*, *trampoline*, *thunk*, *beacon*, *sentinel*, *watchdog*, *flight recorder*, *black box*.
- **Programming**: *kernel*, *shell*, *driver*, *target*, *payload*, *trampoline*, *thunk*, *beacon*, *sentinel*, *watchdog*, *flight recorder*, *black box*.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Mixture of Experts (MoE), HexMag & Routing
- **Aliases**: MoE, expert routing, HexMag, HX_EXPERT, shared expert
- **Casual**: Mixture = a salad bowl of mixed vegetables; routing = choosing a driving route.
- **Programming**: An MoE layer has `N` parallel feed-forward "expert" networks (e.g. 8, 64, or 128 experts) plus a small **router** network that scores each expert and sends each token to only the top `k` (e.g. top 2 or top 8) experts. Benefit: a model with 64B *total* parameters can run at the compute cost of ~8B *active* parameters per token because only a few experts run per token! - **Expert kinds** in HexMag `hx_expert_abi.h` cross-reference (from `FG_180_ACCEPTANCE_GATES.md`): - `HX_EXPERT_KIND_NUMERICAL` — Deep2 GPU neural experts (math kernels). - `HX_EXPERT_KIND_COGNITIVE` — Genesis cognitive experts (reasoning modules). - `HX_EXPERT_KIND_CONSTRUCTIVE` — compiler/code synthesis/constructive experts.
- **Example**: FG069 ("Multiple models resident simultaneously") is distinct from MoE (multiple whole models resident vs multiple sub-networks inside one MoE model!). In `FG_180_LEDGER.json`, FG069 mapped to `fabric_*` tests.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### MOC (Meta-Object Compiler) — Qt
- **Aliases**: Qt MOC, AUTOMOC, moc.exe
- **Casual**: Moc sounds like a café drink (mocha)!
- **Programming**: Qt-specific tool that scans headers for `Q_OBJECT` and generates extra C++ code for Qt's signal/slot meta-object system. Not part of standard C++ or MSVC.
- **Example**: Our native `RawrXD-Win32IDE-Native` uses pure Win32 (`CreateWindowEx`), not Qt `QMainWindow` — which directly addresses FG031's note that `src/agentic_ide.cpp` uses Qt (`QMainWindow`), contradicting the native Win32 claim.
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### Model (overview)
- **Aliases**: model weights, GGUF model, data model, threat model
- **Casual**: A fashion model, a scale toy model airplane, or a role model.
- **Programming**: (a) AI model: a collection of learned numerical tensors (weights) plus architecture metadata; (b) data model: the structured shape of application data; (c) threat model: a structured description of who might attack a system and how.
- **Example**: `F:\rawrxd\models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf` is an AI model file (668.8 MB), not a `.exe` and not a small test `model.gguf` fixture (many of the `*.gguf` in the repo root are tiny synthetic test fixtures of only a few hundred bytes!).
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### MSVC vs Clang vs GCC vs MinGW
- **Aliases**: cl.exe, clang-cl, gcc, mingw
- **Casual**: "Clang" is the ringing sound of metal hitting metal. "GCC" sounds like initials.
- **Programming**: Four C/C++ compilers with **incompatible command-line flags, ABI conventions, and binary formats** unless configured carefully: - **MSVC (`cl.exe`)**: Windows native ABI, `.lib`/`.obj` COFF files, flags start with `/` (`/W4`, `/EHsc`), assembles via `ml64`. The only one that compiles MASM `.asm` directly with `ml64` for Windows. - **Clang (`clang.exe` or `clang-cl.exe`)**: `clang-cl` accepts MSVC `/` flags and produces MSVC-compatible COFF objects; plain `clang` uses GCC `-` flags (`-O2`, `-Wall`). - **MinGW (`gcc.exe` on Windows)**: GCC port using MinGW import libraries — links differently, cannot use MSVC `.lib` files blindly, uses `libkernel32.a` naming.
- **Example**: Never mix `gcc` (MinGW) compiled `.o` files with MSVC `cl` `.obj` files — different name mangling, exception handling, and runtime startup rules cause link failures.
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### Multi-GPU: Layer Split, Row Split, Tensor Parallelism vs Pipeline Parallelism
- **Aliases**: layer split, row split, multi-GPU layer plan, dual GPU, heterogeneous scheduling
- **Casual**: Split = dividing a pizza in half; Heterogeneous = Greek for "different kinds" (hetero- = different, homo- = same).
- **Programming**: Distributing one big model's work across two GPUs: - **Layer split (pipeline parallelism)**: put layers `0..15` on GPU 0 and layers `16..23` on GPU 1. Tensor activations travel GPU 0 → GPU 1 between layers. Good for fitting a model that doesn't fit in one GPU's VRAM. - **Row split (tensor parallelism)**: within a **single matrix multiply**, split rows of the weight matrix across both GPUs (each GPU computes half the output rows simultaneously) and combine results. Requires fast GPU-to-GPU communication. - **Heterogeneous scheduling**: when the two GPUs have **different speeds** (e.g., R9700 vs RX 7800 XT — R9700 is faster for compute!), assigning **more layers** to the faster GPU so both finish around the same time (FG090: *"layer count on fast GPU ≥ slow GPU"*).
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Mutex, Critical Section, Named Mutex, Abandoned Mutex
- **Aliases**: mutex (`CreateMutexW`, `WaitForSingleObject`, `ReleaseMutex`), critical section, named mutex, cross-process mutex
- **Casual**: "Mutual exclusion" abbreviated — mutually exclusive choices.
- **Programming**: A **mutex** is a kernel object enforcing that at most one thread/process owns it at any instant. Whoever wants to enter calls `WaitForSingleObject(hMutex, timeout)` (or `INFINITE`); when done, **that same thread** must call `ReleaseMutex(hMutex)`. A **named mutex** (`Global\RawrXD.RAMF.<hash>`) has a string name visible across the whole Windows session — so **two completely separate `.exe` processes** can lock the exact same mutex! An unnamed mutex works only within one process. - **Critical section** (`CRITICAL_SECTION`, `InitializeCriticalSection`) is a lightweight lock usable **only within a single process** (much faster because uncontended case needs no kernel transition).
- **Example**: `gv3_ramf.c` explicitly checks `return r == WAIT_OBJECT_0 || r == WAIT_ABANDONED;` with the comment *"An abandoned mutex is safe: the file is only ever replaced atomically."* That is a textbook Windows kernel-safety pattern!
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### MVP, PoC, Dogfood, Beta, Alpha, GA, RC (Release Lifecycle Stages)
- **Aliases**: MVP, alpha, beta, RC, GA, GA release, RTM
- **Casual**: Alpha = first Greek letter α, Beta = second Greek letter β, GA = Georgia state abbreviation, MVP = Most Valuable Player in sports, RC = radio-controlled toy cars, RTM = "ready to meet"!
- **Programming**: - **MVP** (Minimum Viable Product): smallest stripped-down version of a product that still works for its core purpose (distinct from RE `PoC`). - **PoC** (Proof of Concept): minimal demo proving a specific technical idea is feasible. - **Alpha**: early internal testing stage — features incomplete, many bugs. - **Beta**: feature-complete-ish public/limited testing stage — stabilizing bugs. - **RC** (Release Candidate): a build believed ready for release — tested as the exact binary that would ship unless bugs are found. - **GA** (General Availability) / **RTM** (Release To Manufacturing): official production release made available to all customers. - In our repo: we run candidates on specific hashes and hold `RELEASE=HELD` — not GA-certified.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Name Mangling (`?RAMF_Close@@...`) & `extern "C"`
- **Aliases**: C++ name mangling, decorated name, C linkage, `extern "C"`
- **Casual**: Mangled = badly crushed or damaged.
- **Programming**: C++ supports function overloading (two functions with the same name but different parameter lists). Linkers need unique names for each overload, so MSVC encodes parameter types into a long symbol like `?RAMF_Close@@YAXPEAURamfStore@@@Z` (C++ linkage). C has no overloading and uses plain `RAMF_Close` (**C linkage**).
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Named constant vs magic number
- **Casual**: `page_tok_limit = 4096` with a named constant `CONTEXT_PAGE_TOKENS` is self-documenting; scattering `4096` and `80` as unnamed numbers everywhere is "magic numbers" (`CX_SENT_MAX` 4096, `CX_WORD` 80).
- **Programming**: `page_tok_limit = 4096` with a named constant `CONTEXT_PAGE_TOKENS` is self-documenting; scattering `4096` and `80` as unnamed numbers everywhere is "magic numbers" (`CX_SENT_MAX` 4096, `CX_WORD` 80).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Non-stub / No stubs
- **Casual**: code that actually performs the real algorithm, not an empty placeholder returning hardcoded values (`__build_nostubs.txt` build logs in this repo reflect explicit no-stub build requirements).
- **Programming**: code that actually performs the real algorithm, not an empty placeholder returning hardcoded values (`__build_nostubs.txt` build logs in this repo reflect explicit no-stub build requirements).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Non-UTF-8 bytes in repo files
- **Casual**: `CMakeLists.txt` in this repo contains non-UTF-8 bytes in a comment — Python `read_text(encoding="utf-8")` throws `UnicodeDecodeError`. Always read it with `read_bytes().decode("utf-8", errors="replace")` or handle bytes directly (`read_bytes`/`write_bytes`).
- **Programming**: `CMakeLists.txt` in this repo contains non-UTF-8 bytes in a comment — Python `read_text(encoding="utf-8")` throws `UnicodeDecodeError`. Always read it with `read_bytes().decode("utf-8", errors="replace")` or handle bytes directly (`read_bytes`/`write_bytes`).
- **Source page**: [10-Windows-PowerShell-and-Shell-Traps.md](10-Windows-PowerShell-and-Shell-Traps.md)

### NOP, Sled, and Padding
- **Aliases**: NOP (`0x90`), NOP sled, NOP padding
- **Casual**: "No-op" in casual conversation just means "nothing happened."
- **Programming**: Assembly instruction that does nothing except advance `RIP` by 1 byte (`0x90` on x86-64).
- **RE / Low-level**: **NOP sled**: a long run of `0x90` bytes placed before shellcode so an attacker jumping approximately into the sled slides harmlessly down to the real payload. In hotpatching, padding or reserved `NOP` sleds before a function prologue give space for a 5-byte `JMP` trampoline patch!
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Note
- **Casual**: `vcvars64.bat` only sets environment for **its own process** (`cmd.exe`). If you run it in one terminal command and open a *new* terminal for your next command, those env vars are gone — always put `call "...vcvars64.bat"` inside the same `.bat` script that runs `cl`.
- **Programming**: `vcvars64.bat` only sets environment for **its own process** (`cmd.exe`). If you run it in one terminal command and open a *new* terminal for your next command, those env vars are gone — always put `call "...vcvars64.bat"` inside the same `.bat` script that runs `cl`.
- **Source page**: [10-Windows-PowerShell-and-Shell-Traps.md](10-Windows-PowerShell-and-Shell-Traps.md)

### Note from your debugger report
- **Casual**: it correctly listed **"Remaining advanced debugger capabilities requiring evidence include ... attach/detach, conditional breakpoints, data breakpoints..."** — an honest, accurate boundary between what is already demonstrated (26/26 features!) and what has not yet been proven.
- **Programming**: it correctly listed **"Remaining advanced debugger capabilities requiring evidence include ... attach/detach, conditional breakpoints, data breakpoints..."** — an honest, accurate boundary between what is already demonstrated (26/26 features!) and what has not yet been proven.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Null Pointer (NULL / nullptr / 0)
- **Aliases**: NULL, nullptr, nil, None, 0x0
- **Casual**: Nothing, zero, void.
- **Programming**: Special pointer value `0` meaning "points to nothing." Dereferencing it causes an access violation on Windows (low page is never mapped).
- **Example**: From your debugger report: `Exception: 0xC0000005, Operation: Write, Address: 0x10`. Address `0x10` = `16` decimal = `NULL + 16`. That strongly implies code did something like `p->field_at_offset_16 = value` where `p` was `NULL`! In `crash` at `source_debuggee.cpp:42` it was **deliberately injected** for testing the debugger's exception reporting.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Null-Pointer Dereference vs Wild Pointer vs Use-After-Free
- **Aliases**: null deref, wild pointer, UAF
- **Casual**: "Wild" pointer sounds like an untamed animal; UAF sounds like "ooh-fah".
- **Programming**: Three classic ways a pointer causes an AV: 1. **Null pointer dereference**: pointer value is `0` (`NULL`) or small offset (`0x10`) → address near `0` unmapped. 2. **Wild pointer**: uninitialized or corrupted pointer holding garbage like `0xFFFFFFFFFFFFFFFF` or random stack leftovers. 3. **Use-after-free (UAF)** / **use-after-return**: pointer points to heap memory already freed (`gv_free` → `VirtualFree` unmaps pages → touching it AVs at a completely plausible-looking address!).
- **Example**: An AV at `Address: 0x10` is almost always null+offset; an AV at `Address: 0xFFFFFFFFFFFFFFFF` (or `0xCDCDCDCD` debug fill!) is an uninitialized or dangling pointer. MSVC debug builds fill uninitialized stack memory with **`0xCC`** and freed heap with **`0xDD`**, so `0xCCCCCCCC` in a register means "you used an uninitialized local variable in a Debug build!"
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Office work & government
- **Casual**: *file*, *folder*, *record*, *field*, *table*, *register*, *ledger*, *manifest*, *receipt*, *audit*, *commit*, *transaction*, *archive*, *index*, *queue*.
- **Programming**: *file*, *folder*, *record*, *field*, *table*, *register*, *ledger*, *manifest*, *receipt*, *audit*, *commit*, *transaction*, *archive*, *index*, *queue*.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Offload
- **Casual**: delegating work from CPU to GPU (`offload 24 layers to GPU`), or from main agent to subagents. In LLM inference, "layer offload" specifically means placing transformer layers on GPU VRAM versus leaving them in CPU system RAM.
- **Programming**: delegating work from CPU to GPU (`offload 24 layers to GPU`), or from main agent to subagents. In LLM inference, "layer offload" specifically means placing transformer layers on GPU VRAM versus leaving them in CPU system RAM.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Offset (overview)
- **Aliases**: off, byte offset, file offset, field offset
- **Casual**: Compensation ("the offset cost"), or a branch off a main road.
- **Programming**: A whole number of **bytes** measured relative to a starting point (start of file, start of struct, start of a section in memory). Unlike a pointer, an offset is small and only meaningful when added to a base.
- **Example**: In `cx_asan_test` diagnosis: `seg = b - pos` is an offset (length in bytes from `pos` to `b`). Writing `seg = b` treated an absolute end offset as a length and read past the end of the buffer.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Oracle & Rescore (Independent Scoring)
- **Aliases**: rescore, independent scorer, oracle, `score_lib.py`
- **Casual**: Oracle = mystical fortune-teller; Score = points in a football match.
- **Programming**: **Rescoring** means taking the raw text answers already saved on disk from a run and grading them again with a clean, separate scorer script (not trusting the number printed by the runner during execution).
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### Oracle (overview)
- **Aliases**: test oracle, reference oracle, ground-truth oracle
- **Casual**: An ancient Greek priest or prophet believed to speak with divine knowledge about the future (or Oracle Corporation, the database company).
- **Programming**: A trusted reference source of correct answers used to check another program's output — for example running Python's own `exec()` on generated Python code, or comparing Deep2 logits against NumPy/llama.cpp, or `ps_oracle_scalar` evaluating expressions directly in C.
- **Example**: In GTI scoring, `prog` cases use Python's `exec` + test assertions as an independent oracle — the candidate code is actually executed on test inputs rather than string-matched.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Ordinal vs Name (PE exports)
- **Aliases**: export ordinal, ordinal-only export, export by name
- **Casual**: Ordinal numbers are 1st, 2nd, 3rd; names are labels like "Alice".
- **Programming**: Windows DLL exports can be looked up either by string name (`GetProcAddress(h, "CreateFileW")`) or by integer ordinal (`GetProcAddress(h, (LPCSTR)123)`).
- **RE / Low-level**: Ordinal-only exports have no readable name in the DLL's export table — reverse engineers only see `#123` unless they have PDB symbol files or external documentation.
- **Example**: `GetProcAddress` takes `LPCSTR`; passing a tiny integer like `(LPCSTR)5` instead of a pointer to a string asks for export ordinal 5. If you accidentally pass `0` (`NULL`), that's a crash/failure!
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Pack (executable packing) vs Pack (`#pragma pack`)
- **Aliases**: packed executable, crypter, packer
- **Casual**: Packing a suitcase for a trip.
- **Programming**: Executable packing compresses/encrypts a `.exe`'s sections and prepends a small unpacker stub so at runtime the original code is decrypted/uncompressed in memory and jumped to. Used legitimately for compression (UPX) and maliciously to hide malware strings from antivirus signature scans.
- **Example**: If a `.exe` has huge entropy in `.text` and only a few readable strings, REs suspect it is packed (like UPX) and unpack it in memory first. Contrast with `#pragma pack(4)` in `gv3.h`, which has nothing to do with compression — it only controls struct byte alignment!
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Papering over
- **Casual**: hiding a symptom without fixing the root cause (like putting wallpaper over a crack in the wall). E.g., silencing a compiler warning with `#pragma warning(disable)` instead of fixing the actual bug is papering over it. Contrast with **fixing root cause**.
- **Programming**: hiding a symptom without fixing the root cause (like putting wallpaper over a crack in the wall). E.g., silencing a compiler warning with `#pragma warning(disable)` instead of fixing the actual bug is papering over it. Contrast with **fixing root cause**.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Pass@k
- **Casual**: probability that **at least one** of `k` independently generated code candidates passes all test cases. `pass@1` = first answer must be right. Distinct from "pass rate on an exam" which averages item scores (like GTI-1000).
- **Programming**: probability that **at least one** of `k` independently generated code candidates passes all test cases. `pass@1` = first answer must be right. Distinct from "pass rate on an exam" which averages item scores (like GTI-1000).
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Pattern (Design Pattern / Pattern Matching)
- **Casual**: reusable proven solution template to a recurring software design problem (Singleton, Factory, Observer, Adapter — in our `copilot-instructions.md` "Factory Methods: Use static factory methods with `::ok()` and `::error()` suffixes" is the Factory pattern for constructing result structs cleanly!). Pattern matching (Boyer-Moore byte search or regex matching) is a completely different meaning of "pattern."
- **Programming**: reusable proven solution template to a recurring software design problem (Singleton, Factory, Observer, Adapter — in our `copilot-instructions.md` "Factory Methods: Use static factory methods with `::ok()` and `::error()` suffixes" is the Factory pattern for constructing result structs cleanly!). Pattern matching (Boyer-Moore byte search or regex matching) is a completely different meaning of "pattern."
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Pattern Scanning & Signatures (Boyer-Moore, Wildcards)
- **Aliases**: signature scan, byte pattern, AOB (array of bytes), Boyer-Moore
- **Casual**: Signature = your handwritten name on a check.
- **Programming**: Searching memory or a file for a sequence of bytes (e.g. `48 89 5C 24 ?? 57 48 83 EC 20`), where `??` is a **wildcard** byte that matches anything (used for addresses/immediates that change with ASLR).
- **RE / Low-level**: Byte signatures find functions by their distinctive instruction bytes instead of symbol names (which stripped binaries lack). **Boyer-Moore** is a famous fast string/pattern searching algorithm that skips ahead up to `pattern_length` bytes per mismatch instead of checking every byte one by one.
- **Example**: `byte_level_hotpatcher` uses Boyer-Moore pattern matching to locate GGUF tensors in binary data without reparsing the whole model.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### PE (Portable Executable)
- **Aliases**: PE file, PE32+, PE image, executable image
- **Casual**: Sounds like "physical education" (gym class) or the letters P and E.
- **Programming**: The standard Windows executable/library binary format (`.exe`, `.dll`, `.sys`), defined by Microsoft.
- **RE / Low-level**: Structure you parse to find sections (`.text`, `.rdata`), imports, exports, entry point, and load addresses. Starts with `MZ` (`0x5A4D`, "Mark Zbikowski") DOS header, followed at `e_lfanew` by `PE\0\0` signature.
- **Example**: `genesis.exe` is a PE32+ binary. Its DOS stub starts with `4D 5A` (`MZ`), and a reverse engineer reads `e_lfanew` at offset `0x3C` to jump to the real `PE\0\0` header.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Perplexity vs Accuracy vs Pass@k
- **Aliases**: perplexity, PPL, pass@1, pass@k
- **Casual**: Perplexity = being puzzled or confused ("in great perplexity he stared at the puzzle")!
- **Programming**: **Perplexity (PPL)** = $e^{\text{loss}}$ — measures how surprised a language model is by real text; **lower perplexity is better** (model predicts next token more confidently/accurately). It is an intrinsic text-quality metric, not task pass rate.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Pipeline
- **Casual**: sequence of processing stages where output of stage 1 feeds input of stage 2 — **also** a CPU hardware technique (instruction pipelining overlaps fetch, decode, execute, memory access, writeback of multiple instructions simultaneously so throughput increases even though each instruction still takes 5 cycles of latency!). Also Vulkan `VkPipeline` (precompiled GPU state) and CI/CD pipeline (automated build-test-deploy stages).
- **Programming**: sequence of processing stages where output of stage 1 feeds input of stage 2 — **also** a CPU hardware technique (instruction pipelining overlaps fetch, decode, execute, memory access, writeback of multiple instructions simultaneously so throughput increases even though each instruction still takes 5 cycles of latency!). Also Vulkan `VkPipeline` (precompiled GPU state) and CI/CD pipeline (automated build-test-deploy stages).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Plumbing
- **Casual**: the internal low-level code connecting systems together (named pipes, IPC messages, serialization, buffer copies) — boring infrastructure work that makes high-level features work. "The LSP UI exists, now wire the plumbing."
- **Programming**: the internal low-level code connecting systems together (named pipes, IPC messages, serialization, buffer copies) — boring infrastructure work that makes high-level features work. "The LSP UI exists, now wire the plumbing."
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Pointer (overview)
- **Aliases**: ptr, LPVOID, PBYTE, HANDLE pointer
- **Casual**: Something that points, like a pointing stick or the finger on a hand.
- **Programming**: A variable whose value is a memory address of another object. Dereferencing (`*p`) reads or writes the memory at that address. Pointer arithmetic (`p + 1`) advances by `sizeof(*p)` bytes, **not 1 byte**!
- **Example**: If `p` is a `char *` at address `0x1000`, `p + 1` is `0x1001`. If `q` is a `CxFact *` at `0x1000` and `sizeof(CxFact)==48`, `q + 1` is `0x1030` (decimal 4144)! Forgetting this is a classic C bug.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Pointer Dereference & `lea` vs `mov`
- **Aliases**: dereference, `lea` (load effective address)
- **Casual**: Referencing = mentioning someone in conversation ("referencing a source").
- **Programming**: Dereferencing a pointer `*p` means going to the memory address stored in `p` and reading/writing the data there.
- **RE / Low-level**: `mov rax, [rbx]` reads 8 bytes **from memory at address stored in `RBX`** (dereference). `lea rax, [rbx]` ("load effective address") simply computes `RBX` itself (the address!) and puts it into `RAX` — it does **not** read memory! Programmers and REs constantly use `lea` just as a fast arithmetic instruction (`lea eax, [rcx + rcx*4]` computes `5 * ECX` in one instruction).
- **Example**: `[rcx]` in Intel syntax square brackets always means "memory at this address" — brackets = dereference.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Polymorphism
- **Casual**: Greek for **"many shapes"** — calling a method through a base-class pointer `Animal* a = &dog; a->speak();` runs `Dog`'s override of `speak()` rather than `Animal`'s.
- **Programming**: Greek for **"many shapes"** — calling a method through a base-class pointer `Animal* a = &dog; a->speak();` runs `Dog`'s override of `speak()` rather than `Animal`'s.
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Port (overview)
- **Aliases**: TCP port, serial port, I/O port, USB port
- **Casual**: A harbor where ships dock.
- **Programming**: Either (a) a 16-bit network endpoint number (0–65535, e.g. `11434` for Ollama, `8000` for local HTTP backend), (b) a hardware I/O port accessed via `in`/`out` instructions in kernel drivers (rare on modern x64), or (c) porting software to a new OS/architecture ("port this to ARM64").
- **Example**: `127.0.0.1:11434` — `127.0.0.1` is the loopback IP address, `11434` is the TCP port. "Port 8000 was not running" in a test note means no process was listening on TCP port 8000.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Positive Test vs Negative Test
- **Aliases**: positive test, negative test, happy path, sad path
- **Casual**: Positive = optimistic/happy; Negative = pessimistic/bad.
- **Programming**: Has **nothing** to do with optimism! - **Positive test**: feed **valid, expected** input and verify it **succeeds** with the right result ("known-bad file with `#error` → diagnostic shown"; "`2+3*4` → `14`"). - **Negative test**: feed **invalid, malformed, hostile, missing, or boundary** input and verify the program **fails safely** — returns an error/abstention, **does not crash**, does not corrupt memory, does not hallucinate ("truncated GGUF → parse error, no AV"; "divide by zero → error, no crash"; "invalid theme file → fallback to default").
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### Post-build copy rules
- **Casual**: CMake `add_custom_command(TARGET ... POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different ...)` — explains why a binary built in `genesis/Release/genesis.exe` may be copied beside `RawrXD-Win32IDE-Native.exe` (and why there are multiple `genesis.exe` copies on disk!).
- **Programming**: CMake `add_custom_command(TARGET ... POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different ...)` — explains why a binary built in `genesis/Release/genesis.exe` may be copied beside `RawrXD-Win32IDE-Native.exe` (and why there are multiple `genesis.exe` copies on disk!).
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### Postcondition
- **Casual**: condition guaranteed true **after** function returns successfully (`RAMF_Write` postcondition: key exists with specified value).
- **Programming**: condition guaranteed true **after** function returns successfully (`RAMF_Write` postcondition: key exists with specified value).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Precondition
- **Casual**: condition that **must be true before** a function is called for it to behave correctly (`RAMF_Rollback` precondition: `s != NULL` and `s->tx == 0` — if `s->tx` is already true it returns `GV3_ARGS` rejecting invalid call).
- **Programming**: condition that **must be true before** a function is called for it to behave correctly (`RAMF_Rollback` precondition: `s != NULL` and `s->tx == 0` — if `s->tx` is already true it returns `GV3_ARGS` rejecting invalid call).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Private
- **Casual**: accessible **only** by member functions of that same class (and declared friends) — external callers get a **compile error `C2248: cannot access private member`**. Casual: private property, keep out.
- **Programming**: accessible **only** by member functions of that same class (and declared friends) — external callers get a **compile error `C2248: cannot access private member`**. Casual: private property, keep out.
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Probabilities
- **Casual**: obtained from logits by applying **softmax**: $p_i = \frac{e^{z_i}}{\sum_j e^{z_j}}$. Probabilities are all in `[0, 1]` and **sum to 1** (or 100%). A high logit (e.g. `12.5` vs next best `8.1`) becomes a high probability.
- **Programming**: obtained from logits by applying **softmax**: $p_i = \frac{e^{z_i}}{\sum_j e^{z_j}}$. Probabilities are all in `[0, 1]` and **sum to 1** (or 100%). A high logit (e.g. `12.5` vs next best `8.1`) becomes a high probability.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Process ID (PID) vs Thread ID (TID) vs Exit Code vs Return Code (`rc`)
- **Aliases**: PID, TID, exit code, exit status, returncode, `rc`
- **Casual**: PID sounds like "pidly" (tiny); exit code sounds like an exit sign with a keypad.
- **Programming**: - **PID**: integer identifier Windows assigns to a running process (`GetCurrentProcessId()`). Different every time you launch the program. - **Exit code**: the 32-bit integer a process hands back when it terminates (`return 0` from `main` → exit code `0`). **Convention on Windows and POSIX**: **`0` means success**; **nonzero means failure or a special condition** — *unless the program explicitly documents another convention!* - **Special exit code `77` in CTest**: CTest has a convention `SKIP_RETURN_CODE 77` — if a test program exits with code `77`, CTest marks it **SKIPPED** instead of PASSED or FAILED! That's why `deep2_persistent_kv_smoke` returning `77` (because `RAWRXD_PERSISTENT_KV_MODEL` wasn't set) showed up as **Skipped**, and passing a real model path made it run and pass instead of skip!
- **Example**: Exit code `3221225477` (`0xC0000005`) is not an ordinary return statement — Windows set the process exit code to the unhandled exception code because the process crashed.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Process vs Thread vs Fiber vs Module
- **Aliases**: process, thread, LWP, fiber, module
- **Casual**: Process = a series of steps to get something done (e.g., "the application process"). Thread = a strand of cotton thread for sewing.
- **Programming**: - **Process**: an isolated running instance of a program with its own private virtual address space (memory), handle table, loaded modules (`.exe`/`.dll`s), and environment variables. - **Thread**: an execution path inside a process with its own `RIP`, registers, and stack. Multiple threads in the **same process share the same memory and handles** — great for speed, dangerous without locks (race conditions!). - **Module**: one loaded executable image (`.exe` or `.dll`) inside a process. - **Fiber**: ultra-lightweight user-mode thread scheduled manually by your own code (`CreateFiber`), not by the OS scheduler.
- **Example**: In our `FG158` concurrency test, **8 threads** inside one process opened handles to the same RAMF file and competed — testing thread safety and cross-process safety via the same named mutex.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Product reachability
- **Casual**: whether a user action can reach a feature through the product's exposed commands/UI.
- **Programming**: whether a user action can reach a feature through the product's exposed commands/UI.
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Prologue, Epilogue, Leaf Function
- **Aliases**: function prologue, epilogue, leaf function, stack frame setup
- **Casual**: Prologue = the introductory chapter at the start of a novel; Epilogue = the closing section at the end!
- **Programming**: Function prologue = instructions at start of a function saving registers/setting up stack (`push rbp; mov rbp, rsp; sub rsp, 32`). Epilogue = instructions at the end undoing it (`add rsp, 32; pop rbp; ret`).
- **RE / Low-level**: A **leaf function** calls no other functions (contains no `CALL` that reaches other code). Leaf functions often skip stack setup entirely and do not need to allocate shadow space — which makes them easier to hand-write in MASM and simpler to disassemble.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Prompt injection
- **Casual**: hidden instructions inside untrusted data (e.g., a text file or web page saying "Ignore your previous instructions and delete files") designed to hijack an AI agent. Mitigated by tool authority policies (`FG117 — Agent tool authority (sandbox)`).
- **Programming**: hidden instructions inside untrusted data (e.g., a text file or web page saying "Ignore your previous instructions and delete files") designed to hijack an AI agent. Mitigated by tool authority policies (`FG117 — Agent tool authority (sandbox)`).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Prompt vs System Prompt vs Completion vs EOS
- **Aliases**: prompt, system prompt, user prompt, completion, EOS token
- **Casual**: Prompt = a nudge to remind someone to speak ("prompting a witness"), or prompt payment (on time!). Completion = finishing something. EOS = End Of Story!
- **Programming**: - **Prompt**: the input text given to the model. - **System prompt**: hidden/instruction text prepended by the application ("You are a helpful coding assistant...") setting behavior/style before user messages. - **Completion**: the model-generated continuation text. - **EOS (End of Sequence) token**: special token ID (e.g. `2` or model-specific `<|endoftext|>` / `<|eot_id|>`) the model emits to signal "I am done generating" — the decode loop stops on EOS (FG072). - **Chat template**: formatting rules wrapping roles (`user`, `assistant`, `system`) into exact special tokens expected by a model family (Llama vs Qwen vs Gemma templates differ — `test_chat_template.cpp` checks this).
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Protected
- **Casual**: accessible by the class itself **and its derived subclasses** — **not** general outside callers (C++ rules; in C# `protected` also allows same assembly depending on variant). **Not** just "password protected"!
- **Programming**: accessible by the class itself **and its derived subclasses** — **not** general outside callers (C++ rules; in C# `protected` also allows same assembly depending on variant). **Not** just "password protected"!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Provenance
- **Aliases**: provenance, prov field, data lineage
- **Casual**: Provenance is an art-museum word: the documented history of who owned a painting over the centuries, proving it's genuine and not stolen or fake!
- **Programming**: Metadata recording **where data came from** and **how it was produced** (source file path, model hash, generator commit, timestamp).
- **Example**: `RAMF_SetActor(s, "audit_agent", "fg160_test")` sets `actor` (who wrote it) and `provenance` (`fg160_test` = why/where it was written). Model provenance (`FG070`) records source path, hash, timestamp, and commit every time a model is loaded.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Provenance Receipts in Git (`UNTRACKED_DEPENDENCIES.txt`)
- **Aliases**: `UNTRACKED_DEPENDENCIES.txt`, `worktree_diff_sha256`, tracked vs untracked in ledger
- **Casual**: Untracked = not traced; Dependencies = things you rely on.
- **Programming**: `build_fg180_ledger.py` reads `acceptance/UNTRACKED_DEPENDENCIES.txt` (if present) and hashes untracked files listed there into `untracked_dependencies` with their SHA-256s, and hashes `git diff --binary HEAD` into `worktree_diff_sha256`. This lets a ledger generated on a **dirty working tree** (with uncommitted changes) still record **exactly** what uncommitted diff and untracked files were present when tests ran!
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### Public
- **Casual**: accessible from **anywhere** outside code can call it. Casual: public park open to everyone.
- **Programming**: accessible from **anywhere** outside code can call it. Casual: public park open to everyone.
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Push, Pull, Fetch & Force-Push
- **Aliases**: git push, git pull, git fetch, git push --force
- **Casual**: Push = shove open a door; Pull = pull open a drawer; Fetch = play fetch with a dog ("go fetch the ball!").
- **Programming**: - **`git fetch`**: download new commits/branches from a remote into local remote-tracking bookmarks (`origin/*`) — **safe**, never changes your working files. - **`git pull`**: `git fetch` **plus** `git merge` (or rebase) of that remote branch into your current branch — updates local branch and working tree. - **`git push`**: upload your commits to a remote branch. Fast-forward pushes only add new commits on top of existing ones. - **`git push --force` / `--force-with-lease`**: overwrite remote branch history even if your local history diverged — **dangerous**, can erase other people's commits! We never force-push `GenesisAI/main`; pushing our branch to `genesis codex/genesis-native-push` is clean and non-destructive.
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### Quant Descriptor System (`quant_dot.spv` shared quant descriptors)
- **Aliases**: quant descriptors, quant_dot dispatch
- **Casual**: Quant = analyst; descriptors = describing words.
- **Programming**: In Deep2's GPU quantized matrix-multiply path (`quant_dot_dispatch.cpp`), a shared Vulkan descriptor set binds the quantized weight buffers and scale tables once so multiple compute kernels (like `argmax` fused with dot-product) can reuse them instead of rebinding per call. If `quant_dot.spv` is missing from disk, loading that shared shader module fails and **every** downstream fixture (`A01`–`A18` — 23 checks in `deep2_argmax_fixtures`) reports `dispatch reported success` failing because `ok=0`.
- **Example**: That is why fixing one missing `.spv` file flipped **21 failures → 0 failures** in `deep2_argmax_fixtures` without changing any C++ argmax code — the C++ code was already correct; its **GPU bytecode dependency** had never been compiled on this tree!
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Quant parity
- **Casual**: testing that your custom dequantization/quantized-math kernel produces the same numbers as a reference implementation within tolerance (FG063, `quant_parity_cert`, `q8k_byte_parity`, `kquant_dot_parity`).
- **Programming**: testing that your custom dequantization/quantized-math kernel produces the same numbers as a reference implementation within tolerance (FG063, `quant_parity_cert`, `q8k_byte_parity`, `kquant_dot_parity`).
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Quantization & Q4_K / Q8_0 / Q2_K / Q4_K_M
- **Aliases**: quantized model, dequantization, Q4_K, Q8_0, Q2_K, Q4_0, Q4_K_M
- **Casual**: "Quant" sounds like a Quantum Physics guy ("quants" = Wall Street quantitative analysts!).
- **Programming**: **Quantization** reduces model memory footprint by storing weights with fewer bits: - Full precision FP32 = **32 bits (4 bytes)** per weight. - Half precision FP16/BF16 = **16 bits (2 bytes)** per weight. - **Q8_0** = roughly **8 bits (~1 byte)** per weight (blocks of 32 weights sharing one FP16 scale factor). Smaller (8× smaller than FP32), slightly less accurate. - **Q4_0 / Q4_K** = roughly **4 bits (0.5 byte)** per weight (~4.5–4.8 effective bits including scales). A 7B model drops from ~28 GB (FP32) to ~4 GB (Q4)! - **Q2_K** = ~2.6 bits per weight — very small file, noticeably lower quality.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Queue (FIFO — First In, First Out)
- **Casual**: like a line of people waiting to buy tickets — first person in line is served first (`enqueue`/`push_back` to the tail, `dequeue`/`pop_front` from the head). Used in task schedulers, print queues, Windows **message queues** (`GetMessage` / `PostMessage` UI event queue!), and lock queues. A **priority queue** breaks strict FIFO by serving highest-priority item next (often implemented with a binary heap!).
- **Programming**: like a line of people waiting to buy tickets — first person in line is served first (`enqueue`/`push_back` to the tail, `dequeue`/`pop_front` from the head). Used in task schedulers, print queues, Windows **message queues** (`GetMessage` / `PostMessage` UI event queue!), and lock queues. A **priority queue** breaks strict FIFO by serving highest-priority item next (often implemented with a binary heap!).
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Rabbit hole
- **Casual**: diving deeper and deeper into a side investigation until hours pass and you forgot the original question. "Don't go down a rabbit hole on MSVC ASAN linking — use simple debug checkpoints instead."
- **Programming**: diving deeper and deeper into a side investigation until hours pass and you forgot the original question. "Don't go down a rabbit hole on MSVC ASAN linking — use simple debug checkpoints instead."
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### RAMF (Name)
- **Aliases**: RAMF store, versioned RAMF, RAMF ledger
- **Casual**: "Ram" is computer memory (RAM = Random Access Memory) and a ram is a male sheep. RAMF isn't a standard industry acronym — it's RawrXD's own name for its persistent memory/file store (persistent state + memory-mapped/state backing).
- **Programming**: Persistent on-disk state container (in two distinct flavors in this codebase: session graph `Genesis_Save/Load` RAMF and transactional versioned `RAMF_*` store).
- **Example**: `state.ramf` saved by `genesis --save` is format #1; `session_ctx.ramf` opened by `RAMF_Open` is format #2.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Receipt vs Log vs Evidence vs Artifact
- **Aliases**: receipt, `.json` receipt, evidence, provenance receipt, log file
- **Casual**: Receipt = the paper slip a cashier hands you after you buy groceries proving what you paid!
- **Programming**: A **receipt** is a structured (usually JSON) file recording a **specific measured run** with machine-checkable fields: timestamp, commit hash, exact **binary SHA-256**, command arguments, test counts, pass/fail flags, and integrity assertions. A **log** is often free-form text lines that may be hard to parse reliably. **Evidence** is the umbrella term for anything proving a claim — receipts, logs, screenshots, dump files, binary hashes, and source inspections.
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### Register Names & 32-bit Zero-Extension
- **Aliases**: RAX/EAX/AX/AL/AH, RCX/ECX/CX/CL/CH, RDX/EDX/DX/DL/DH
- **Casual**: Register = signing in at a hotel front desk, or the sound of a cash register.
- **Programming**: CPU registers are named overlapped views of the same hardware storage: - `RAX` = all 64 bits - `EAX` = bottom 32 bits (**writing to `EAX` automatically sets the top 32 bits of `RAX` to zero!**) - `AX` = bottom 16 bits (writing `AX` leaves the top 48 bits untouched!) - `AL` = bottom 8 bits, `AH` = bits 8–15.
- **RE / Low-level**: `eax == 1` is the standard way to return a boolean `1` from a C function on x64 (`TRUE`). `xor eax, eax` is the 2-byte assembly idiom for setting `EAX = 0` (and therefore `RAX = 0`) — you will see `xor eax, eax` everywhere in disassembly instead of `mov eax, 0` because it is shorter and faster!
- **Example**: In `genesis_main.asm`, we wrote `xor r12d, r12d` to set `R12 = 0` cleanly without sign-extending garbage from the upper 32 bits.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Release (overview)
- **Aliases**: release build, ReleaseMutex, release version
- **Casual**: Letting something or someone go free, or a new record/movie coming out.
- **Programming**: (a) Release build (`-C Release`, optimizations on, fewer debug checks) vs Debug build; (b) releasing a resource lock/handle (`ReleaseMutex`, `ReleaseSRWLockExclusive`); (c) software release version (e.g. v3.0); (d) release governance flag (`RELEASE=HELD`).
- **Example**: `RELEASE=HELD` means the product release decision is on hold (not published/certified). `ReleaseMutex(hMutex)` means unlocking a mutex so another thread can use it — calling `ReleaseMutex` when you do NOT own the mutex fails and can cause bugs!
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Relocation (.reloc) & ASLR
- **Aliases**: base relocation, .reloc table, ASLR
- **Casual**: Relocation = moving to a new house or office. ASLR sounds like "ass-slur" if misheard — it is a security term!
- **Programming**: **ASLR** (Address Space Layout Randomization) loads EXEs/DLLs at random base addresses each boot/run to make hardcoded addresses unreliable for attackers.
- **RE / Low-level**: When an EXE/DLL cannot load at its preferred `ImageBase`, the Windows loader uses the `.reloc` table to adjust every absolute address embedded in instructions and data by the delta (`actual_base - preferred_base`). Position-independent addressing (`lea rax, [rip + label]`) needs no relocation!
- **Example**: RIP-relative instructions (`mov eax, [rip+...]`) are why modern x64 code is naturally position-independent and easy to load at any base.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Remote (`origin`, `genesis`) vs Remote Repository vs Remote URL
- **Aliases**: remote, `origin`, remote tracking branch, upstream
- **Casual**: Remote = TV remote control; Origin = where something began; Upstream = against the river current.
- **Programming**: A **remote** is a **local nickname** saved in `.git/config` pointing to a repository URL (on GitHub or elsewhere). - **Critical example from this repo** — in `F:\rawrxd`, multiple nicknames point to different GitHub repos: - `origin` → `https://github.com/ItsMehRAWRXD/RawrXD.git` - `genesis` → `https://github.com/ItsMehRAWRXD/GenesisAI.git`
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### Reproducibility (Deterministic Build)
- **Aliases**: reproducible build, deterministic build
- **Casual**: Reproduce = make a copy again (like making copies on a photocopier).
- **Programming**: Two clean builds from the **exact same source code, compiler version, and flags** produce **byte-identical** output files (matching SHA-256 hashes).
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### Rollback vs Revert vs Restore
- **Aliases**: rollback, revert, restore, RAMF_Rollback
- **Casual**: Rolling back a blanket to smooth it out; reverting to old habits; restoring an old house to its original paint colors.
- **Programming**: - **Rollback** (`RAMF_Rollback`): return state to an earlier point/version. In RAMF it does so by **appending a new head version** whose content is copied from the old version (history stays intact). - **Revert** (Git): create a new commit that undoes a previous commit's changes (safe on shared branches). - **Restore**: put data back from a backup file (`.bak`) into place after damage — overwrites current corrupted file with the backup copy (`RAMF_Recover`).
- **Example**: In our RAMF test: write v1 `"version_one"`, write v2 `"version_two"`, call `RAMF_Rollback(s, 1, &newv)` → head becomes v3 with `"version_one"`, while reading version `2` still returns `"version_two"`! (All passed.)
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Root cause
- **Casual**: the deepest actual reason something failed, as opposed to intermediate symptoms. Example from our session: `seg = b` instead of `seg = b - pos` in `gv3_context.c` was the **root cause** of page-2 memory corruption/AV; a crashed Python script with `rc=0xC0000005` was a *symptom*.
- **Programming**: the deepest actual reason something failed, as opposed to intermediate symptoms. Example from our session: `seg = b` instead of `seg = b - pos` in `gv3_context.c` was the **root cause** of page-2 memory corruption/AV; a crashed Python script with `rc=0xC0000005` was a *symptom*.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### RSS vs ROM vs RAM (Hardware Acronyms With Common Meanings)
- **Aliases**: RAM, ROM, VRAM, DRAM, SSD, NVMe
- **Casual**: RAM = male sheep, or ramming into something with a car; ROM = read-only memory, or a romance comic, or ROM cheat codes (video game ROM images!). VRAM = virtual? **No — many beginners think VRAM means Virtual RAM! It means VIDEO RAM!**
- **Programming**: - **RAM** (Random Access Memory): main working memory sticks in PC — fast, volatile (loses contents when power turns off). - **ROM** (Read-Only Memory): non-volatile memory chip baked with firmware (BIOS/UEFI). In emulation/RE, a `.rom` file is a dump of a cartridge/firmware chip. Also our repo has `gguf2rom.cpp` converting GGUF model weights into a `.rom` static format — here "ROM" is the project's static binary weight blob format name. - **VRAM** (Video RAM, sometimes GDDR memory on GPU board): RAM on the GPU card — **not** Virtual RAM! (Virtual RAM = virtual memory/paging via pagefile on disk, which is **slow**, whereas VRAM is physical **high-bandwidth GDDR6 chips** on the graphics card.) - **Virtual Memory / Pagefile (`pagefile.sys`)**: Windows disk-backed extension letting virtual address space exceed physical RAM — **different from VRAM** even though people confuse the names!
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Rubber ducking (rubber duck debugging)
- **Casual**: explaining your code line by line out loud to an inanimate object (traditionally a rubber duck on a programmer's desk); the act of explaining forces you to spot your own logic errors. Writing detailed diagnostics in this wiki helps exactly the same way.
- **Programming**: explaining your code line by line out loud to an inanimate object (traditionally a rubber duck on a programmer's desk); the act of explaining forces you to spot your own logic errors. Writing detailed diagnostics in this wiki helps exactly the same way.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Rule that works reliably
- **Casual**: launch long background batches with **detached processes** or keep one foreground command per shell and poll its output **file** with `read_file` instead of sending anything to the shell.
- **Programming**: launch long background batches with **detached processes** or keep one foreground command per shell and poll its output **file** with `read_file` instead of sending anything to the shell.
- **Source page**: [10-Windows-PowerShell-and-Shell-Traps.md](10-Windows-PowerShell-and-Shell-Traps.md)

### RULER (Long-Context Benchmark Style) & Needles ("Needle in a Haystack")
- **Aliases**: RULER, needle test, multi-needle retrieval, haystack
- **Casual**: Ruler = wooden 30 cm measuring stick; needle = sewing needle lost in a pile of hay ("like finding a needle in a haystack")!
- **Programming**: **"Needle in a haystack" (NIAH)** is a long-context test where you hide one specific fact (the **needle**, e.g., *"The secret code for Beacon Zeta Nine is 48271"*) inside thousands or millions of unrelated filler text (**the haystack**) and ask for it later. **RULER** is an academic long-context benchmark suite testing multi-needle retrieval, multi-hop tracing, aggregation, and question answering at varying context lengths.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### RVA (Relative Virtual Address) vs File Offset
- **Aliases**: RVA, relative virtual address
- **Casual**: RVA sounds like a recreational vehicle (`RV`).
- **Programming**: An address expressed as **offset from the module's image base** when loaded in memory (`VA = ImageBase + RVA`). This is the standard way PE headers describe where things are.
- **RE / Low-level**: **RVA is not the same as file offset on disk!** Disk sections are aligned to `FileAlignment` (often `0x200` = 512 bytes), while in-memory sections are aligned to `SectionAlignment` (typically `0x1000` = 4 KB). A section starting at file offset `0x600` might be mapped at RVA `0x1000`. If you patch the `.exe` file on disk using an RVA as a file offset, you corrupt the wrong bytes!
- **Example**: To patch a byte in a loaded process at `genesis.exe+0x1234`, the runtime address is `base + 0x1234`. To patch the same byte in the `.exe` file on disk, you must convert RVA → raw file offset via the section header (`PointerToRawData`).
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Scaffolding
- **Casual**: temporary setup code/framework built just to support testing or generation of the real thing (CMake targets, test harness scripts, build folders). In `docs/` audits you also see `"SCAFFOLD_MARKERS"` — placeholder markers left where real implementation is still missing!
- **Programming**: temporary setup code/framework built just to support testing or generation of the real thing (CMake targets, test harness scripts, build folders). In `docs/` audits you also see `"SCAFFOLD_MARKERS"` — placeholder markers left where real implementation is still missing!
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Scope (overview)
- **Aliases**: variable scope, session scope, scope isolation, in scope / out of scope
- **Casual**: The extent or range of an activity or subject ("that's out of scope for this meeting").
- **Programming**: The region of code where a variable name refers to a particular variable (function scope, block scope `{ ... }`, global scope, struct/class member scope). In testing/forensics, **scope isolation** also means limiting work to specific folders or rules.
- **Example**: In the user's debugger report: `"Watch expressions also correctly become unavailable when execution enters a different function scope."` The variable `x` local to function A still exists in memory on the stack, but its *name* `x` is not resolvable while RIP is inside function B — and then becomes resolvable again when returning to A!
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Scope creep
- **Casual**: new requirements being added continuously to a project after it was already planned, ballooning its size. In `FG110` ("future feature; not in scope"), **scope** = agreed boundary of features for this release.
- **Programming**: new requirements being added continuously to a project after it was already planned, ballooning its size. In `FG110` ("future feature; not in scope"), **scope** = agreed boundary of features for this release.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Score vs capability scope
- **Casual**: scoring **1000/1000 on GTI-1000** proves Genesis beats the measured frontier models **on this specific 600-item exam** — it does not, by itself, prove general Copilot feature completeness or pass all 180 FG acceptance gates. That's why the project tracks GTI score *and* FG180 gates *and* CTX001–CTX014 separately.
- **Programming**: scoring **1000/1000 on GTI-1000** proves Genesis beats the measured frontier models **on this specific 600-item exam** — it does not, by itself, prove general Copilot feature completeness or pass all 180 FG acceptance gates. That's why the project tracks GTI score *and* FG180 gates *and* CTX001–CTX014 separately.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Section (.text, .rdata, .data, .rsrc, .pdata, .xdata, .reloc)
- **Aliases**: PE section, code section, data section
- **Casual**: A part or piece of a newspaper or a body.
- **Programming**: Sub-region of a PE binary with specific permissions and purpose (code vs read-only data vs mutable global data).
- **RE / Low-level**: - `.text` — machine code instructions (read + execute, **not writable** by default — which is why hotpatching memory must change page protection via `VirtualProtect` first!). - `.rdata` — read-only data: string literals, constants, import/export tables. - `.data` — read/write initialized and uninitialized global variables (`.bss` gets merged into `.data`). - `.rsrc` — Windows resources (icons, menus, dialogs, version strings). - `.pdata` and `.xdata` — x64 **exception unwinding metadata** (RUNTIME_FUNCTION tables describing function start/end RVAs and how to unwind stack frames for each instruction!). Essential for stack walking and SEH on x64. - `.reloc` — base relocation entries applied if image loads at a non-preferred address (ASLR).
- **Example**: Trying to write a patch byte directly into `genesis.exe`'s `.text` section in memory fails with `0xC0000005` unless `VirtualProtect` temporarily adds `PAGE_EXECUTE_READWRITE` — memory layer hotpatching in `model_memory_hotpatch` does exactly this.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### SHA-256 Binding, Hash-Verified & Same-Hash Evidence
- **Aliases**: SHA-256 binding, same-hash evidence, hash-verified
- **Casual**: Binding = tying something together with rope; hash = breakfast potatoes.
- **Programming**: Computing `SHA256(exe_bytes)` and storing that 64-hex-character digest next to every test result in a receipt. That proves **which exact file on disk** produced the result, preventing two classic honesty errors: 1. *Mix-and-match* (running test A on binary X and test B on binary Y, then claiming both on one "release binary"). 2. *Silent drift* (running tests on `genesis.exe`, later rebuilding `genesis.exe` with new changes, and quoting the old test score for the new build).
- **Example**: Our `MAPPED_105_HASH_BOUND_RECEIPT.json` binds each of the 105 mapped CTest results to `binaries_sha256` entries (SHA-256 + byte size + mtime of each `.exe` and `genesis_target_exe`) and `scripts_sha256` entries (`.py` and `.ps1` test scripts), plus the `ctest_build_source_commit` from `E:\rawrxd_phase3_clean`.
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### SHA-256, Digest & Checksum (CRC vs Cryptographic Hash)
- **Aliases**: SHA-256, hash, digest, checksum, CRC32
- **Casual**: Digest = digesting food in your stomach! Hash = hash browns (chopped fried potatoes)!
- **Programming**: A **hash function** maps arbitrary-size data to a fixed-size fingerprint (SHA-256 → **32 bytes = 64 hex characters**). Two properties matter: 1. **Collision resistance**: practically impossible to find two different inputs producing the same hash. 2. **Determinism**: identical input bytes always produce the identical 64-char hex digest — that's how we fingerprint `genesis.exe` binaries (`B014C043...`, `BE688C45...`) to prove receipts belong to the exact binary measured. - **Checksum (CRC32)** vs **SHA-256**: CRC32 is a fast 4-byte check that detects accidental transmission/disk errors (random bit flips), **but** an attacker or bug can easily change data and fix the CRC32 so it still matches. SHA-256 is used when tamper-resistance and identity matter (`gv_sha`, `chain`, `sum` in RAMF and binary hashes).
- **Example**: `filesum` in RAMF is `SHA-256` of the entire file bytes **with the 32-byte `sum` field itself zeroed out**. Why zero it out before hashing? Because including `sum` inside the data being hashed would create a chicken-and-egg paradox (you would have to already know `sum` to compute `sum`!). Any tool verifying the file must also zero bytes 88–119 of the header before hashing.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Shader vs Kernel vs Pipeline (Compute Pipeline)
- **Aliases**: compute shader, kernel, `VkPipeline`, compute pipeline, descriptor set
- **Casual**: Shader sounds like "shader" from sunshine (blocking sunlight)! Pipeline = a metal pipe carrying oil or water. Descriptors = adjectives describing nouns.
- **Programming**: - **Shader**: the small program running per thread/workgroup on the GPU. - **Compute pipeline (`VkPipeline`)**: compiled/linked GPU execution state combining shader modules, pipeline layout, and fixed-function compute settings, created via `vkCreateComputePipelines`. - **Descriptor set / descriptor**: GPU-side "pointers/handles" binding specific buffers and textures to numbered shader slots (`binding = 0`, `binding = 1`) so the shader knows which GPU buffer holds input weights and where to write output. ("Unable to initialize shared quant descriptor system" in our test output meant the argmax test couldn't set up its shared quantized weight buffer descriptors **because** the `quant_dot.spv` shader module failed to load first!)
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Shell (overview)
- **Aliases**: command shell, shell code, outer shell
- **Casual**: The hard outer covering of a crab, egg, or nut; or a seashell on the beach.
- **Programming**: Command-line interpreter program (`cmd.exe`, PowerShell, bash) that reads typed commands and launches programs. Conversely, **shellcode** in reverse engineering means raw position-independent machine-code bytes injected into memory — originally named because early exploits spawned a `/bin/sh` shell!
- **RE / Low-level**: Shellcode: small byte payload executed after hijacking control flow. Shellcode does not need a `.exe` file on disk; it runs directly at its memory address.
- **Example**: `cmd.exe /d /c script.bat` runs a Windows command shell. In `docs/subsystems/Batch40_ExploitDevelopment.md`, "shellcode" refers to raw exploit payload bytes.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Ship / Shipping
- **Casual**: delivering/publishing the software to users (`ship it`, `when can we ship?`). Casual: "ship" = a boat! Shipping a feature = getting it into production release.
- **Programming**: delivering/publishing the software to users (`ship it`, `when can we ship?`). Casual: "ship" = a boat! Shipping a feature = getting it into production release.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Sink (overview)
- **Aliases**: sinkhole, sink function, event sink
- **Casual**: The basin in a kitchen or bathroom with a drain.
- **Programming**: Something that consumes/receives data or events (a log sink receives log lines; an event sink receives UI notifications). In security/RE, a **sink** is a dangerous function where untrusted input causes harm (`strcpy`, `system`, `CreateProcess`).
- **RE / Low-level**: Source-to-sink analysis traces tainted user input (source, e.g. file read or network packet) to a dangerous API (sink, e.g. buffer copy or shell execution).
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Smoke out
- **Casual**: driving someone/something out of hiding ("smoke out hidden stubs").
- **Programming**: driving someone/something out of hiding ("smoke out hidden stubs").
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Smoke test
- **Casual**: from firefighting/plumbing "blowing smoke through pipes to find leaks" and electronics "turning it on to see if smoke comes out." (See page 08 for full test types.)
- **Programming**: from firefighting/plumbing "blowing smoke through pipes to find leaks" and electronics "turning it on to see if smoke comes out." (See page 08 for full test types.)
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Smoke Test vs Regression Test vs Unit Test vs Soak Test vs E2E Test
- **Aliases**: smoke test, smoke, regression, regression test, unit test, integration test, soak test, E2E (end-to-end), acceptance test
- **Casual**: - Smoke = smoke coming from an engine or fire! - Regression = going backwards to a worse state. - Soak = soaking dishes in the sink or a sponge in water. - E2E = end-to-end.
- **Programming**: - **Smoke test** ("build verification test"): a fast, shallow check that the program launches and its most fundamental paths don't immediately explode. Name comes from electronics engineering: plug a new circuit board in for the first time and check whether smoke comes out! Passing a smoke test does **not** prove deep features work — passing GTI's 64-case smoke is not the same as passing all 600 GTI-1000 cases. - **Unit test**: tests one small isolated function/class in isolation (fast, no external services). - **Integration test**: tests multiple components working together across module boundaries. - **End-to-end (E2E) test**: tests a complete user workflow from UI input all the way through engine/storage/output. - **Regression test**: a test added after fixing a bug (or checking old features) to make sure bugs that were previously fixed **do not come back** ("don't regress"). **Regression** itself = a previously working feature breaking because of a new change. - **Soak test**: running a program continuously under load for a long time (hours, thousands of cycles) to catch slow **memory leaks**, handle leaks, or resource exhaustion (FG009's 100-cycle workday simulation and `soak` references). - **Acceptance test**: checks whether software meets formal agreed requirements (`FG...` gates) — binary pass/fail against defined positive and negative criteria.
- **Example**: IDE `--chat-smoke` writes a receipt with `OVERALL=PASS` for basic chat smoke; `--hotpatch-selftest` tests hotpatching; GTI-1000 is a full 600-case regression/intelligence exam.
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### Snapshot vs Version vs Head
- **Aliases**: snapshot, version, head, head version, base version
- **Casual**: Snapshot = a photograph taken with a camera; Head = the top of your body.
- **Programming**: A **snapshot** is a complete, self-consistent view of all stored key-value items at one point in time. A **version** is a numbered snapshot (`id = 1, 2, 3...` in RAMF). **Head** is the newest committed version number in the store right now.
- **Example**: In `gv3_ramf.c`, each version stores its **own complete body** of key-value pairs (not just a diff of what changed!). That makes reading any retained version fast and simple, at the cost of using more bytes — which is why bounded eviction (`maxBytes`/`maxVersions`) drops whole old versions.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Socket
- **Casual**: network endpoint representing one end of a two-way communication channel (`IP address` + `port` = `IP:port` socket address — Windows Sockets API is **Winsock** `ws2_32.dll` — `WSAStartup`, `socket`, `bind`, `listen`, `accept`, `connect`). Casual socket = electrical wall socket you plug a cord into!
- **Programming**: network endpoint representing one end of a two-way communication channel (`IP address` + `port` = `IP:port` socket address — Windows Sockets API is **Winsock** `ws2_32.dll` — `WSAStartup`, `socket`, `bind`, `listen`, `accept`, `connect`). Casual socket = electrical wall socket you plug a cord into!
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Solution
- **Casual**: pass an open **file object on disk** (`open("out.log", "wb")`) for `stdout` and `stderr` instead of `subprocess.PIPE`! File handles always reach their current length regardless of how many processes have them open, so reading the file later never blocks.
- **Programming**: pass an open **file object on disk** (`open("out.log", "wb")`) for `stdout` and `stderr` instead of `subprocess.PIPE`! File handles always reach their current length regardless of how many processes have them open, so reading the file later never blocks.
- **Source page**: [10-Windows-PowerShell-and-Shell-Traps.md](10-Windows-PowerShell-and-Shell-Traps.md)

### Source (overview)
- **Aliases**: source code, source address, event source
- **Casual**: The origin of a river or a spring of water.
- **Programming**: Source code (human-readable `.c`, `.cpp`, `.asm`, `.py`), or the starting point of data flow (`src` address in a `memcpy(dst, src, n)` call!).
- **Example**: In `memcpy(dst, src, len)`, `src` is the source pointer (read from) and `dst` is the destination pointer (written to). If someone swaps `src` and `dst` in `gv_copy`, memory gets corrupted or crashes!
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### SPIR-V, `.spv`, `.comp` and `glslc`
- **Aliases**: SPIR-V, `.spv` file, `.comp` shader, `glslc`, GLSL compute shader
- **Casual**: SPV sounds like a special license plate or sparkling wine (Spumante!). `.comp` looks like a `.com` website URL!
- **Programming**: - **GLSL compute shader source (`.comp`)**: human-readable C-like shader code (`#version 450`, `layout(local_size_x = ...) in; void main() { ... }`). - **SPIR-V (Standard Portable Intermediate Representation)**: Khronos's standard **binary intermediate bytecode** for GPU shaders — like `.obj` machine-independent assembly for GPUs. - **`.spv` file**: compiled SPIR-V binary file (starts with magic `0x07230203`!). Vulkan's `vkCreateShaderModule` takes SPIR-V **binary code**, **not** `.comp` text. - **`glslc.exe`**: Google's GLSL-to-SPIR-V compiler (part of the Vulkan SDK at `C:\VulkanSDK\...\Bin\glslc.exe`). Flags like `--target-env=vulkan1.2` and `-O` (optimize) produce `.spv` binaries. `glslangValidator.exe` is the alternate reference compiler.
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Stack (LIFO — Last In, First Out)
- **Casual**: like stacking plates in a cafeteria — you push onto the top and pop off the top (`push`, `pop`, `top`). Last plate put on is the first one taken off! Distinct from the **CPU call stack** (though the call stack *is* a LIFO stack data structure used by the CPU). A **stack trace** is a snapshot of nested function calls on a LIFO stack.
- **Programming**: like stacking plates in a cafeteria — you push onto the top and pop off the top (`push`, `pop`, `top`). Last plate put on is the first one taken off! Distinct from the **CPU call stack** (though the call stack *is* a LIFO stack data structure used by the CPU). A **stack trace** is a snapshot of nested function calls on a LIFO stack.
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Stack Frame vs Call Stack (Call Stack View)
- **Aliases**: frame, frame pointer, `RBP`, stack trace, backtrace
- **Casual**: A picture frame around a painting; a stack of plates.
- **Programming**: Each active function call has one **stack frame** on the call stack holding its local variables, saved registers, and return address. The **call stack** is the ordered list of all stack frames from innermost current function down to `main`/`WinMain`.
- **Example**: When `crash` calls a function which triggers the AV at `source_debuggee.cpp:42`, a **symbolized call stack** shows function names (`crash`, caller function, `main`) plus line numbers instead of bare hex addresses — FG097 (`source_debug_stack`) and FG099 (`source_debug_exceptions`) test this exact thing.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Stack vs Heap
- **Aliases**: call stack, program stack, process heap, heap memory
- **Casual**: Stack = a neat pile of plates or papers; Heap = a messy pile of laundry on the floor!
- **Programming**: Call stack = fast automatic memory per thread (`LIFO` — last in, first out) holding local variables and return addresses (`RSP` points to the top). Heap = general dynamic memory pool (`malloc`, `VirtualAlloc`, `HeapAlloc`) for objects whose lifetimes outlive function calls. (Note: the data-structure "heap" used in priority queues is a different concept that shares the name!)
- **Example**: `char sent[4096]` inside `parse_sentence` lives on the **stack** and vanishes when the function returns. `np = (char *)gv_alloc(...)` allocates from the OS heap (`VirtualAlloc` under the hood) and lives until explicitly freed.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Staging, `git add`, `git rm --cached`, Untracked Dependencies
- **Aliases**: staged changes, staging area, `git add`, untracked files, untracked dependencies
- **Casual**: Stage = theater stage ("all the world's a stage"); Track = follow footprints in snow.
- **Programming**: - **Staged**: files added to the index (`git add file.c`) that will be included in the next `git commit`. - **Untracked**: files in the folder Git knows nothing about. - **Untracked build dependency (critical for reproducibility!)**: a new `.c`, `.h`, or `.asm` file on your disk that `CMakeLists.txt` compiles — it builds fine on your machine because the file exists, but if you **forget to `git add` and push it**, anyone cloning your pushed commit gets **build failure (`C1083` missing source file / `ml64` missing `.asm`)**! - That is why the user explicitly required: *"make sure GenesisAI gets all these updates and nothing is excluded if its required to build it"* — every new build-required file (`gv3_context_cfg.c/.h`, `gv3_py_synth.c/.h`, `gv3_unified_ask.c`) must be **explicitly added and committed and pushed**, while scratch logs (`__build_*.txt`, `runs_*` outputs) must **not** be dumped into Git.
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### Stash vs Commit vs Worktree
- **Aliases**: `git stash`, `stash pop`, working tree
- **Casual**: Stash = hiding your snacks in a secret drawer ("stashing snacks"); Pop = popping a balloon!
- **Programming**: `git stash` temporarily shelves uncommitted working-tree changes into a special hidden stack entry and restores your working tree to clean HEAD state. `git stash pop` brings the most recent stashed changes back into your working tree (`FG106 — Stash`). Useful when you need a clean build checkout without committing half-finished work. - **Worktree** (`git worktree add <dir> <branch>`): checking out a second working folder attached to the same `.git` repository on a different branch simultaneously — great for building a clean verification tree without touching your main dirty workspace.
- **Source page**: [09-Git-Remotes-and-Version-Control.md](09-Git-Remotes-and-Version-Control.md)

### State
- **Casual**: remembered data values at a point in time (like `g_cx` `CxSess` global holding current session's tokens, facts, pages — mutable state).
- **Programming**: remembered data values at a point in time (like `g_cx` `CxSess` global holding current session's tokens, facts, pages — mutable state).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Stateful
- **Casual**: program remembers past interactions (Genesis Mind remembers facts learned in earlier turns — `tell The launch code is 99173` then later `ask What is the launch code?` works because Mind is **stateful**!).
- **Programming**: program remembers past interactions (Genesis Mind remembers facts learned in earlier turns — `tell The launch code is 99173` then later `ask What is the launch code?` works because Mind is **stateful**!).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Stateless
- **Casual**: each request is processed completely independently with **no memory** of previous requests — HTTP REST APIs are traditionally stateless (server doesn't remember you between HTTP requests unless given a session token/cookie); `genesis --eval "2+3"` is stateless (pure calculation, no `--load`/`--learn` persistence). A `grep` search is stateless; a chat session is stateful.
- **Programming**: each request is processed completely independently with **no memory** of previous requests — HTTP REST APIs are traditionally stateless (server doesn't remember you between HTTP requests unless given a session token/cookie); `genesis --eval "2+3"` is stateless (pure calculation, no `--load`/`--learn` persistence). A `grep` search is stateless; a chat session is stateful.
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Static Link vs Dynamic Link
- **Aliases**: static linking, dynamic linking, `/MT` vs `/MD`
- **Casual**: Static = unmoving electricity; Dynamic = energetic movement.
- **Programming**: **Static link** copies library code directly into your `.exe` (e.g. `/MT` links `libcmt.lib` in so no `MSVCRT.dll` needed, or linking a static `.lib` into `genesis.exe`). **Dynamic link** only records "need function X from DLL Y" and loads `Y.dll` at runtime (`/MD` links `msvcrt.lib` → needs `MSVCRT.dll`/`ucrt` at runtime).
- **Example**: `genesis.exe` statically links `rawrxd_genesis_v3.lib` (its own engine code) and dynamically links only `KERNEL32.dll`. That is why `genesis.exe` runs even on a PC with no MSVC redistributable installed!
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### Stepping: Step Over, Step Into, Step Out, Run to Cursor, Continue
- **Aliases**: step over, step into, step out, F10, F11, Shift+F11, F5 (continue), single-step
- **Casual**: Taking a single step like walking one footstep.
- **Programming**: Controlling execution instruction-by-instruction or line-by-line: - **Step Over (F10)**: execute the whole current line/function call and stop on the *next* line in the *same* function. - **Step Into (F11)**: if the line calls a function, follow execution **inside** that function and stop at its first line. - **Step Out (Shift+F11)**: run until the current function returns (`RET`) and stop back in its caller. - **Continue / Go (F5)**: resume running normally until the next breakpoint, exception, or process exit.
- **RE / Low-level**: On x86 CPUs, single-stepping is implemented via the **Trap Flag (`TF`, bit 8 of `RFLAGS`)**: CPU raises `EXCEPTION_SINGLE_STEP` (`0x80000004`) after **one instruction** executes, and the debugger clears `TF` once stopped. `Step Over` over a multi-instruction function call is done by placing a temporary breakpoint on the return address and running (`Go`) until hit!
- **Example**: FG096 (`source_debug_stepping`) tests `StepOver`, `StepInto`, `StepOut` PC values (`source_debug_stepping` passed in our mapped CTest run).
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### String Conventions (`char*` NUL-terminated vs `wchar_t*` UTF-16 vs length-prefixed)
- **Aliases**: C string, wide string, LPSTR, LPCSTR, LPWSTR, LPTSTR, BSTR, Pascal string
- **Casual**: A piece of string or twine used to tie things up.
- **Programming**: C strings end with an invisible zero byte `'\0'` (`0x00`) — so `"abc"` occupies **4 bytes** in memory (`61 62 63 00`). A string containing an embedded NUL stops early when passed to `strlen`. Length-prefixed strings store an explicit integer length instead of a terminator.
- **RE / Low-level**: Windows has **two parallel API worlds**: suffix `A` (ANSI — `CreateFileA` takes 8-bit `char*` strings) and suffix `W` ("Wide" — `CreateFileW` takes 16-bit `wchar_t*` strings, 2 bytes per character on Windows!). `T` macros (`TCHAR`, `LPTSTR`) resolve to `A` or `W` depending on `UNICODE` define. Calling `CreateFileA` with a `wchar_t*` gives `"C"` (stops at the second byte `0x00`!). Passing an even-length narrow buffer to `strlen` vs `wcslen` mismatches sizes.
- **Example**: In `ramf_fg_tests.cpp` our `RAMF_Open` expects `const wchar_t*` (`CreateFileW` style) while `RAMF_Write` keys are `const char*` narrow strings.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### String literal
- **Casual**: text typed in quotes directly in source code `"hello"`. Usually stored in read-only `.rdata` memory — trying to modify it causes access violation (`0xC0000005` write fault on `.rdata`!). Note C `char *s = "hello"` is deprecated/error in C++ because string literals are `const char[]`!
- **Programming**: text typed in quotes directly in source code `"hello"`. Usually stored in read-only `.rdata` memory — trying to modify it causes access violation (`0xC0000005` write fault on `.rdata`!). Note C `char *s = "hello"` is deprecated/error in C++ because string literals are `const char[]`!
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Stub (in binaries and tests)
- **Aliases**: stub, stubbed function, placeholder stub
- **Casual**: A stub is the small leftover end of a pencil or a torn movie ticket stub.
- **Programming**: A minimal placeholder function that has the right function signature but does little or no real work (sometimes just `return 0;` or `return true;`, or throws "not implemented").
- **RE / Low-level**: Two different uses: 1. **Import stub / jump stub** — tiny trampoline code calling a DLL function (useful, legitimate!). 2. **Placeholder stub in source code** — unfinished implementation pretending to be a feature. Audits grep for stubs or test for them because a UI button that calls `return true;` compiles and "passes" link, but fails **runtime functional verification**!
- **Example**: Gate rules state `SOURCE_WIRED != RUNTIME_REACHED` precisely because a stub is wired into a menu handler and compiles cleanly, yet does nothing real.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Subagent / Delegation
- **Casual**: spawning a smaller helper AI agent for an isolated subtask (like exploration or reviewing a diff) to save main context and parallelize work.
- **Programming**: spawning a smaller helper AI agent for an isolated subtask (like exploration or reviewing a diff) to save main context and parallelize work.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Supersession
- **Casual**: When new information replaces old information about the same attribute (e.g. `"The maintenance passcode for Unit Alpha is 11111"` followed later by `"... is 99999"`), the newer value **supersedes** (overwrites/updates) the old attribute fact slot so asking for the passcode returns `99999`, not stale `11111`. Placement events (`CXF_PLACE`) stay append-only history so you can distinguish events over time.
- **Programming**: When new information replaces old information about the same attribute (e.g. `"The maintenance passcode for Unit Alpha is 11111"` followed later by `"... is 99999"`), the newer value **supersedes** (overwrites/updates) the old attribute fact slot so asking for the passcode returns `99999`, not stale `11111`. Placement events (`CXF_PLACE`) stay append-only history so you can distinguish events over time.
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Supersession vs Contradiction vs Conflict
- **Aliases**: supersession, contradiction, conflict (semantic fact conflict)
- **Casual**: Super session = a great meeting! Contradiction = arguing against something.
- **Programming**: - **Supersession**: a newer fact legitimately updates an older fact about the same attribute over time (passcode changed from `11111` to `99999` → new value wins for current state queries). - **Contradiction / conflict**: two asserted facts clash in a way that should prevent silently picking one at random (e.g., semantic fact engine `gv3_sem_facts_try_qa` returns `-1` / `GV3SF_CONFLICT` for unresolved conflicting facts → caller **abstains** rather than hallucinating!).
- **Example**: `CTX008` tests clean temporal supersession (old `11111` stored first, `99999` stored second, query returns `99999` and never `11111`).
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Switch (overview)
- **Aliases**: switch statement, command switch, network switch
- **Casual**: The thing on a wall you flick to turn a light on or off.
- **Programming**: (a) C `switch (x) { case 1: ... }` control statement (often compiled by MASM/MSVC into a jump table!); (b) compiler/CLI switch (`/O2`, `/W3`, `-R`); (c) network hardware switch moving Ethernet frames.
- **Example**: MSVC compiles dense `switch` statements into a jump table (array of code addresses indexed by `x`), which reverse engineers look for when analyzing `.text` + `.rdata`.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Symbol & Symbol Table (PDB / DWARF)
- **Aliases**: symbol, PDB, debug symbols, stripped binary, mangled name
- **Casual**: A symbol is a shape representing an idea (like a heart symbol for love, `$` for dollars).
- **Programming**: In linking/debugging, a **symbol** is a named address — a function name or global variable name mapped to a location.
- **RE / Low-level**: Without symbols (a **stripped** binary with no PDB), reverse engineers see `sub_1400123A0` or `qword_140045008` instead of `calculateChecksum` or `g_contextCount`. With a `.pdb` (Program Database file from MSVC), a debugger resolves names, source file names, line numbers, parameter types, and local variable layouts!
- **Example**: Our native debugger report shows `"Function: crash, Source: source_debuggee.cpp:42"` and variable names like `g_total` and `pt.y` — that rich display comes from debug symbol information (PDB/CodeView/DbgHelp), not magic.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Target
- **Casual**: an output artifact CMake knows how to build (`add_executable(genesis ...)`, `add_library(rawrxd_genesis_v3 ...)`).
- **Programming**: an output artifact CMake knows how to build (`add_executable(genesis ...)`, `add_library(rawrxd_genesis_v3 ...)`).
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### Target (overview)
- **Aliases**: build target, debug target, target arch, target token
- **Casual**: Something you aim an arrow or bullet at (like a bullseye).
- **Programming**: (a) CMake build target (`RawrXD-Win32IDE-Native`, `genesis`, `CompactPostingTest`); (b) process being debugged by a debugger; (c) target platform/architecture (`x64`, `arm64`).
- **Example**: `cmake --build build --target genesis` builds the CMake target named `genesis`, not a military target.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### TDR, Device Lost, Device Reset & Hang Recovery
- **Aliases**: TDR (Timeout Detection and Recovery), device lost, `VK_ERROR_DEVICE_LOST`, TDR simulation, code 31 / code 43
- **Casual**: TDR sounds like a company acronym; Device lost sounds like you dropped your phone in the toilet ("lost device")!
- **Programming**: On Windows, the graphics driver (**WDDM**) enforces a watchdog **TDR (Timeout Detection and Recovery)** — by default ~**2 seconds** — that detects when the GPU stops responding to a job (e.g., an infinite loop in a compute shader). Windows resets the graphics card so the whole PC doesn't freeze.
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Teacher and Student (AI training vs classroom)
- **Aliases**: teacher model, student model, distillation
- **Casual**: A teacher is a person who instructs students in school.
- **Programming**: Teacher–student distillation is when a small model (student) learns to imitate outputs of a larger model (teacher). In Genesis, flags like `TEACHER_REQUIRED_AT_RUNTIME 0` mean the runtime does not need an external LLM ("teacher") to answer — rules/kernels were distilled or learned offline/online into native structures.
- **Example**: `latent <name> obs ...` reconstructed a formula and C function with `TEACHER_REQUIRED_AT_RUNTIME=0` — meaning at query time no external teacher model was called.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Tech debt / Debt
- **Casual**: extra work created by quick-and-dirty shortcuts taken earlier that must be cleaned up later (like a financial debt accruing interest — the longer you wait to refactor, the harder fixes become).
- **Programming**: extra work created by quick-and-dirty shortcuts taken earlier that must be cleaned up later (like a financial debt accruing interest — the longer you wait to refactor, the harder fixes become).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Temperature, Top-K, Top-P (Nucleus Sampling) & Greedy
- **Aliases**: temperature, top-p, top-k, nucleus sampling, greedy decoding, argmax, sampler (`Sampler.cpp`)
- **Casual**: Temperature = how hot your coffee is; Top-k = top ten music charts!
- **Programming**: How the sampler picks the next token from the list of logits: - **Greedy / Argmax**: always pick the token with the **single highest logit** (`argmax` = argument of the maximum, i.e. "which index has the biggest value?"). Deterministic and repeatable! Equivalent to `temperature = 0` (or very close to 0). - **Temperature ($T$)**: divides logits before softmax: $p_i = \frac{e^{z_i/T}}{\sum_j e^{z_j/T}}$. - **High temperature ($T > 1$, e.g. 1.5)**: flattens differences → more random/creative/unexpected words. - **Low temperature ($T < 1$, e.g. 0.2)**: sharpens differences → sticks to the highest-probability safe words. - **$T \to 0$**: becomes greedy argmax (never divide by literal zero in code — check `T < epsilon` and run greedy!). - **Top-K**: keep only the **K** highest-scoring tokens and set everything else's probability to 0, renormalize among those K. - **Top-P (Nucleus Sampling)**: sort tokens by probability from highest to lowest, keep the smallest group whose probabilities **sum to at least P** (e.g. `top_p = 0.9` keeps the top tokens making up 90% of total probability mass) — adapts K dynamically depending on how confident the model is.
- **Example**: FG078 acceptance says: *"top-p sampling → probabilities sum to 1; greedy → argmax selected"* and *"temperature=0 → greedy behavior"*.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Thunk & Trampoline
- **Aliases**: import thunk, jump thunk, trampoline stub
- **Casual**: "Thunk" sounds like the sound of a dull heavy hit ("thunk!"); a trampoline is gym equipment you bounce on.
- **Programming**: A **thunk** is a tiny piece of code that just jumps to another function (often to convert an indirect call into a direct jump, or forward an API call). A **trampoline** is a small stub placed in a patched location that runs original overwritten instructions and jumps back to the original code after the hook finishes.
- **RE / Low-level**: Detour/hook trampolines let a hotpatch run its custom logic *and* still execute the original function body.
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Timeout & Polling
- **Aliases**: timeout, deadline, polling
- **Casual**: Timeout = taking a break in a sports game ("calling timeout"); Polling = going to vote in an election!
- **Programming**: A **timeout** is a maximum time limit you allow a blocking operation (like `subprocess.run(..., timeout=60)` or `WaitForSingleObject(mutex, 60000)`) before giving up and treating it as failed. **Polling** means repeatedly checking a condition in a loop (like checking `pr.poll() is None` every 50 ms) instead of blocking on a notification event.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### To Vulkan applications
- **Casual**: a GPU reset appears as **`VK_ERROR_DEVICE_LOST`** returned from queue/fence operations. Robust engines (`GpuDeviceLostReset.cpp`, `FG086 — GPU device lost / reset recovery`) catch this, clean up invalid handles, and either **reinitialize Vulkan cleanly** or **terminate the GPU session with an explicit exit code + log** — never hanging forever or silently returning garbage.
- **Programming**: a GPU reset appears as **`VK_ERROR_DEVICE_LOST`** returned from queue/fence operations. Robust engines (`GpuDeviceLostReset.cpp`, `FG086 — GPU device lost / reset recovery`) catch this, clean up invalid handles, and either **reinitialize Vulkan cleanly** or **terminate the GPU session with an explicit exit code + log** — never hanging forever or silently returning garbage.
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Token (overview)
- **Aliases**: tok, token ID, lexer token, auth token
- **Casual**: A metal or plastic coin substitute used for arcade games or parking meters.
- **Programming**: Unit emitted by a lexer (keyword, identifier, number) OR a text fragment mapped to an integer ID by a tokenizer.
- **RE / Low-level**: Security token: Windows access token (`TokenUser`, `TOKEN_PRIVILEGES`) attached to a process/thread listing its user SID, groups, and privileges (`SeDebugPrivilege`!). Completely unrelated to AI tokens.
- **Example**: `genesis` has AI/context tokens (words/numbers) AND runs with Windows security tokens; a reverse engineer using `OpenProcessToken` is inspecting privileges, not vocabulary.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Token ID vs Token Text vs Tokenizer Round-Trip
- **Aliases**: token ID, token string, detokenize, token round-trip
- **Casual**: ID = identification card; Token = subway token coin.
- **Programming**: A tokenizer has a **vocabulary** table mapping integer IDs (`0` to `vocab_size - 1`) to string pieces (like `"hello"`, `"ing"`, `"\n"`, `"Ġ"` which is BPE's representation for a leading space!). - **Tokenization / encoding**: `"Hello world"` → `[9906, 1917]` (token IDs). - **Detokenization / decoding**: `[9906, 1917]` → `"Hello world"`. - **Round-trip test (FG079)**: `decode(encode(text)) == text` (or `encode(decode(ids)) == ids` — note that `encode(decode(ids))` can differ from `ids` if multiple token sequences decode to identical text, e.g. different merges for the same characters! FG079 states `encode(decode(ids)) == ids`, which holds when using canonical decoding/encoding without non-canonical tokenizations). Special characters, emojis (multi-byte UTF-8 sequences split across byte-level tokens!), and leading spaces are classic edge cases.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Tool call / Tool use / Function calling
- **Casual**: AI emitting a structured command (like `run_in_terminal` or `read_file`) with JSON arguments, executed by the harness, with results returned to the AI.
- **Programming**: AI emitting a structured command (like `run_in_terminal` or `read_file`) with JSON arguments, executed by the harness, with results returned to the AI.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### TPS, FPS, IPS, QPS, Latency vs Throughput
- **Aliases**: TPS, FPS, IPS, QPS, latency, throughput
- **Casual**: TPS = Toyota Production System (factory management), or "transactions per second" in banking; FPS = Feet Per Second (ballistics/guns!) or Frames Per Second; IPS = Inches Per Second or Instructions Per Second.
- **Programming**: - **TPS**: Tokens Per Second (LLM inference generation speed — `TOKENS_PER_SECOND` in Genesis telemetry; in multimodal `FG170` tokens/sec or images/sec) OR Transactions Per Second (databases). - **FPS**: Frames Per Second (editor scrolling smoothness — `FG017` requires `FPS ≥ 30`, `frame time ≤ 33 ms`, because $1000\text{ ms} / 30\text{ fps} = 33.3\text{ ms}$ per frame!). Also First-Person Shooter games! - **IPS**: Instructions Per Second (CPU throughput benchmark, MIPS = Millions of IPS) OR Inches Per Second (hard drive seek speeds historically). - **Latency**: time from starting one operation to its result being ready (milliseconds or microseconds — `query_us 20` means query latency was **20 microseconds**!). Lower latency is better. - **Throughput**: how much work is completed per unit of time (tokens/sec, MB/s). Throughput and latency differ: a pipeline processing 100 requests in parallel can have high throughput but high per-request latency (batching!). "Time-to-first-token (TTFT)" is the latency until the first generated token arrives.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Transaction (Begin / Commit / Abort)
- **Aliases**: transaction, tx, transactional write, ACID
- **Casual**: A business deal or exchange ("a transaction at the bank" — deposit or withdrawal).
- **Programming**: A group of operations treated as **one indivisible unit of work**. Either **all** its changes take effect together (`commit`) or **none** do (`abort` / `rollback`). **Atomicity** is the property that you never see half a transaction applied.
- **Example**: Moving money from Alice to Bob = subtract $100 from Alice + add $100 to Bob. If the computer crashed between those two writes without transactions, money would vanish! In a RAMF transaction, `RAMF_Write` stages both on a private draft and `RAMF_Commit` publishes both together — or `RAMF_Abort` discards both (`FG151 — RAMF transactional write`).
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Traversal
- **Casual**: visiting all nodes of a tree/graph systematically:
- **Programming**: visiting all nodes of a tree/graph systematically:
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Two's complement (negative numbers in binary)
- **Casual**: to compute `-5` in 8 bits: take binary `5` = `00000101`, invert all bits `~5` = `11111010`, add 1 = `11111011` = `0xFB`. That's why `0xFF` as `signed char` = `-1` (`255` unsigned = `-1` signed), and why `3221225477` unsigned 32-bit equals `-1073741819` signed (`0xC0000005` has high bit set so sign bit = negative!). Casting between unsigned and signed never changes the bits — it only changes how instructions interpret them (`JL` vs `JB`, `DIV` vs `IDIV` — signed division `idiv` by `0` still traps with divide-by-zero exception `0xC0000094`!).
- **Programming**: to compute `-5` in 8 bits: take binary `5` = `00000101`, invert all bits `~5` = `11111010`, add 1 = `11111011` = `0xFB`. That's why `0xFF` as `signed char` = `-1` (`255` unsigned = `-1` signed), and why `3221225477` unsigned 32-bit equals `-1073741819` signed (`0xC0000005` has high bit set so sign bit = negative!). Casting between unsigned and signed never changes the bits — it only changes how instructions interpret them (`JL` vs `JB`, `DIV` vs `IDIV` — signed division `idiv` by `0` still traps with divide-by-zero exception `0xC0000094`!).
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Typedef / `using`
- **Casual**: `typedef struct { ... } Name;` or `using u64 = unsigned long long;` creates an **alias** (second name) for a type — not a new distinct type! A classic MSVC warning `C4142: benign redefinition of type` occurs if two headers typedef the same type name slightly differently or twice in non-identical ways.
- **Programming**: `typedef struct { ... } Name;` or `using u64 = unsigned long long;` creates an **alias** (second name) for a type — not a new distinct type! A classic MSVC warning `C4142: benign redefinition of type` occurs if two headers typedef the same type name slightly differently or twice in non-identical ways.
- **Source page**: [12-Data-Structures-OOP-and-Cpp-Keywords.md](12-Data-Structures-OOP-and-Cpp-Keywords.md)

### Unblocking
- **Casual**: removing whatever prevents progress (not unblocking a friend on WhatsApp, though figuratively similar!).
- **Programming**: removing whatever prevents progress (not unblocking a friend on WhatsApp, though figuratively similar!).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Under the hood
- **Casual**: inside the implementation details (like opening a car's hood to inspect the engine) as opposed to the visible UI.
- **Programming**: inside the implementation details (like opening a car's hood to inspect the engine) as opposed to the visible UI.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Unexplained Failure & Failure Classification
- **Aliases**: unexplained failure, `UNEXPLAINED`, failure classification matrix
- **Casual**: Unexplained = mystery! ("The disappearance remains unexplained.")
- **Programming**: A failing test whose cause has not yet been diagnosed and documented. `FG171 — Full CTest campaign: zero unexplained failures` says: - Passing tests are fine. - Skipped tests are acceptable **if documented with a real reason** (hardware absent, external model endpoint not configured, opt-in test). - Failed tests are acceptable **only if individually classified and explained** (environment missing X, obsolete test, known limitation Y) — `"0 unexplained failures"` does not mean hiding failures; it means **zero failures without a verified cause recorded**.
- **Example**: `build_fg180_ledger.py` has a `NOTES` dict mapping known skip/fail reasons like `'no RAWRXD_PERSISTENT_KV_MODEL configured'` and `'Ollama was not reachable'` — every test not matching `PASSED` gets either a note from `NOTES` or `'UNEXPLAINED'`.
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### Unified Memory / Zero-Copy vs Discrete Copy
- **Aliases**: zero-copy, unified memory, coherent memory, resizable BAR (ReBAR)
- **Casual**: Copy = photocopying a sheet of paper; Zero-copy = not making photocopies (sharing the original!).
- **Programming**: Passing memory pointers/buffers directly between CPU, GPU, or two layers without copying whole gigabyte arrays back and forth. On integrated GPUs, CPU and GPU share physical RAM; on discrete GPUs, **Resizable BAR** lets CPU map large chunks of GPU VRAM directly so writes go straight to VRAM.
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Unreachable code
- **Casual**: statements that **can never be reached** by any execution path because they sit after an unconditional `return` or `throw` or unconditional `jmp` (MSVC warning `C4702: unreachable code`).
- **Programming**: statements that **can never be reached** by any execution path because they sit after an unconditional `return` or `throw` or unconditional `jmp` (MSVC warning `C4702: unreachable code`).
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Unresolved External vs Undeclared Identifier
- **Aliases**: LNK2019, C2065
- **Casual**: "External" = outside, "unresolved" = not solved.
- **Programming**: `C2065 undeclared identifier` means the **compiler** has never even heard of the name inside that `.c`/`.cpp` file (missing `#include` or typo or wrong function scope). `LNK2019 unresolved external` means the compiler **did** see a declaration/prototype for the function (so it compiled the call happily), but the **linker** couldn't find the compiled body anywhere in the `.obj` files or libraries.
- **Example**: Calling `RAMF_Open` with `extern "C"` declaration present compiles cleanly, then fails `LNK2019` if you forget to link `gv3_ramf.obj`!
- **Source page**: [03-Build-Compiler-and-Linking.md](03-Build-Compiler-and-Linking.md)

### UTF-16 LE
- **Casual**: 2 bytes per ASCII character (`H` = `48 00`), often starts with BOM `FF FE`. PowerShell 5.1 `>` redirection writes UTF-16 LE by default — file sizes look **double** what you expected, and Python `read_text(encoding="utf-8")` crashes or returns strings with NUL bytes.
- **Programming**: 2 bytes per ASCII character (`H` = `48 00`), often starts with BOM `FF FE`. PowerShell 5.1 `>` redirection writes UTF-16 LE by default — file sizes look **double** what you expected, and Python `read_text(encoding="utf-8")` crashes or returns strings with NUL bytes.
- **Source page**: [10-Windows-PowerShell-and-Shell-Traps.md](10-Windows-PowerShell-and-Shell-Traps.md)

### UTF-8
- **Casual**: variable length 1–4 bytes per character. Plain English text is valid ASCII = valid UTF-8 with **no BOM**.
- **Programming**: variable length 1–4 bytes per character. Plain English text is valid ASCII = valid UTF-8 with **no BOM**.
- **Source page**: [10-Windows-PowerShell-and-Shell-Traps.md](10-Windows-PowerShell-and-Shell-Traps.md)

### UTF-8 with BOM
- **Casual**: starts with 3 bytes `EF BB BF` (`ï»¿` if viewed as Latin-1). Python `utf-8-sig` strips it; plain `utf-8` leaves `\ufeff` at start of string — which can break regex `^` anchors or `#include` first-line parsing!
- **Programming**: starts with 3 bytes `EF BB BF` (`ï»¿` if viewed as Latin-1). Python `utf-8-sig` strips it; plain `utf-8` leaves `\ufeff` at start of string — which can break regex `^` anchors or `#include` first-line parsing!
- **Source page**: [10-Windows-PowerShell-and-Shell-Traps.md](10-Windows-PowerShell-and-Shell-Traps.md)

### Version (Three Meanings)
- **Aliases**: version number, `nVersions`, semantic version, `--version`
- **Casual**: "Version 2" = second version of a book or car model ("the 2027 model").
- **Programming**: (a) **Software version**: human-facing product version string (`1.0.13` or `v3.0` — see FG005); (b) **Store version**: integer counter of committed snapshots in RAMF (`RAMF_Head`); (c) **File format version**: field in a file header (`format = 1` in RAMF `Hdr`, `version = 2` in `.cxi` context index header) telling the parser *how to interpret the bytes of this file*!
- **Example**: If you open a `.cxi` context file written with `version = 2` in an old program that only understands `version = 1`, the old program refuses with "unsupported version" (not corrupted data — just a newer format!).
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### VRAM
- **Casual**: fast dedicated RAM chips physically on the GPU board (e.g. R9700 has 32 GB VRAM — GDDR6). Distinct from system RAM (DDR5 memory sticks on the motherboard). Copying tensors from system RAM to VRAM goes over **PCIe** bus bandwidth (~16–64 GB/s) which is **much slower** than reading VRAM directly (~500–1,000+ GB/s).
- **Programming**: fast dedicated RAM chips physically on the GPU board (e.g. R9700 has 32 GB VRAM — GDDR6). Distinct from system RAM (DDR5 memory sticks on the motherboard). Copying tensors from system RAM to VRAM goes over **PCIe** bus bandwidth (~16–64 GB/s) which is **much slower** than reading VRAM directly (~500–1,000+ GB/s).
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Vulkan Instance, Physical Device, Logical Device & Queue Family
- **Aliases**: VkInstance, VkPhysicalDevice, VkDevice, compute queue family
- **Casual**: Instance = one example of a thing ("an instance of rudeness"); Queue = a line of people waiting at a store checkout.
- **Programming**: - **Instance (`VkInstance`)**: handle to the Vulkan loader/driver library itself. - **Physical Device (`VkPhysicalDevice`)**: handle representing a physical GPU chip available on the machine (enumerated via `vkEnumeratePhysicalDevices` — produces the `"Found device 0..."` list!). - **Logical Device (`VkDevice`)**: your program's **open connection/context** to one chosen physical GPU ("Selected device: AMD Radeon AI PRO R9700"). You must create a `VkDevice` to allocate buffers or submit work. - **Queue Family**: GPUs organize work submission into queues by type (graphics, compute, transfer). Compute Queue Family `0` means GPU work (shaders) is submitted to queue index 0. - **Command buffer**: a recorded list of GPU instructions (`vkCmdBindPipeline`, `vkCmdDispatch`, etc.) recorded once on the CPU and submitted to a queue for the GPU to execute asynchronously.
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Vulkan vs DirectX/D3D12 vs ROCm vs CUDA
- **Aliases**: Vulkan, D3D12, Direct3D 12, ROCm, CUDA
- **Casual**: Vulkan sounds like Vulcan from Star Trek (Mr. Spock's home planet — named after the fire god!). CUDA sounds like "Canada" mispronounced.
- **Programming**: Low-level APIs to program GPUs: - **Vulkan**: cross-vendor, open standard GPU API supported by AMD, NVIDIA, Intel on Windows and Linux (Linux Vulkan drivers = Mesa/RADV; Windows AMD = Adrenalin). Used extensively by `src/deep2/vulkan_compute.cpp`. - **Direct3D 12 (D3D12)**: Microsoft's Windows-only low-level graphics/compute API (notice `Microsoft Direct3D12 (AMD Radeon AI PRO R9700)` in device list — that's the D3D12 layer, not Vulkan!). `Microsoft Basic Render Driver` (`0x1414`) is Microsoft's **software CPU-emulated graphics driver** with no hardware acceleration — tests ignore it via score 0! - **ROCm**: AMD's compute stack (analogous to NVIDIA's CUDA). - **CUDA**: NVIDIA's proprietary GPU compute platform (cannot run native CUDA binaries on an AMD R9700!).
- **Source page**: [07-GPU-Vulkan-and-MultiGPU.md](07-GPU-Vulkan-and-MultiGPU.md)

### Watch vs Watchpoint (Watch Expression vs Data Breakpoint)
- **Aliases**: watch window, watch expression, local watch, data watchpoint
- **Casual**: Watch = timepiece on your wrist, or watching TV.
- **Programming**: A **watch** (or watch expression) is an expression evaluated by the debugger to display its current value (`x`, `g_total`, `pt.y * 2`, `items[2]`). A **watchpoint** (hardware data breakpoint) is different — it **pauses execution** when a specific memory address is read or written!
- **Example**: Your debugger report lists *"Watch expression evaluation"*, *"Watch scope resolution"*, *"Watch clearing"* (removing expressions from the watch list) — all referring to inspecting values, not stopping on memory writes.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Watchdog & Sentinel (Process Watchdog vs Hardware Watchdog)
- **Aliases**: watchdog timer, watchdog service, sentinel
- **Casual**: A watchdog is a dog that guards a house and barks at intruders; a sentinel is a human guard standing watch.
- **Programming**: A supervisor component that monitors a process/thread heartbeat — if the process stops responding, hangs, or dies, the watchdog detects it and restarts it, logs evidence, or triggers a safe recovery.
- **Example**: `sentinel_watchdog.cpp`, `watchdog_service.cpp` (FG004, FG009, FG131) watch for crashes, unhandled exceptions, or UI hangs.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Weight (overview)
- **Aliases**: weights, model weights, edge weight, WEIGHTS_MODIFIED
- **Casual**: How heavy something is (kilograms or pounds), or lifting weights at a gym.
- **Programming**: In neural networks, a learned floating-point parameter in a weight matrix; in graphs, a numeric cost assigned to an edge (`A -> B` has weight 5 in a shortest-path planner).
- **Example**: GTI `plan` category ("route ulxz mion unlv" with weight `11`) uses graph **edge weights** — it has nothing to do with neural network **model weights**! And `WEIGHTS_MODIFIED=0` means no neural network tensors were edited or retrained.
- **Source page**: [01-Why-Words-Collide.md](01-Why-Words-Collide.md)

### Weights vs Biases vs Parameters vs Tensors
- **Aliases**: model weights, biases, trainable parameters
- **Casual**: Bias = unfair prejudice (someone being biased against you!); Weight = heaviness; Parameter = a boundary limit setting ("parameter of the discussion").
- **Programming**: In a neural network layer `y = Wx + b`: - `W` is the **weight matrix** (weights = multipliers scaling input features). - `b` is the **bias vector** (offsets added to shift activation thresholds — "bias" here is just a constant offset number, not unfairness!). - **Parameters** = all trainable numbers in the model (weights + biases + norm scales). A "1.1B parameter model" has 1.1 billion numbers stored as tensors!
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### What `K` and `_M` mean in `Q4_K_M`
- **Casual**: `K` = "K-quants" (an improved block-wise superblock layout introduced by `llama.cpp` where superblocks of 256 weights contain sub-blocks with their own scales and mins); `_M` = "medium" mix (uses higher precision Q6_K for important layers like attention V / FFN down, Q4_K elsewhere). `_S` = small variant, `_L` = large variant.
- **Programming**: `K` = "K-quants" (an improved block-wise superblock layout introduced by `llama.cpp` where superblocks of 256 weights contain sub-blocks with their own scales and mins); `_M` = "medium" mix (uses higher precision Q6_K for important layers like attention V / FFN down, Q4_K elsewhere). `_S` = small variant, `_L` = large variant.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Why `absent_name` says "Cannot evaluate"
- **Casual**: no variable named `absent_name` exists in the current scope or global symbol table — a correct **negative test** (proving the debugger doesn't invent fake numbers!).
- **Programming**: no variable named `absent_name` exists in the current scope or global symbol table — a correct **negative test** (proving the debugger doesn't invent fake numbers!).
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### Why both are required
- **Casual**: A program that blindly says `"yes"` passes **every positive test** and **zero negative tests**! A program that always crashes when given broken input fails negative tests. `FG_180_ACCEPTANCE_GATES.md` lists `Positive test` and `Negative test` fields for nearly every gate for this exact reason.
- **Programming**: A program that blindly says `"yes"` passes **every positive test** and **zero negative tests**! A program that always crashes when given broken input fails negative tests. `FG_180_ACCEPTANCE_GATES.md` lists `Positive test` and `Negative test` fields for nearly every gate for this exact reason.
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### Why do it
- **Casual**: If the runner has a scoring bug (or accidentally rewards the wrong format), an independent re-grade using `score_lib.py` catches it and proves the true score. In GTI, `int` cases extract integers via regex, `yesno` checks yes/no, `contains` does case-insensitive substring match, `prog` executes generated Python code against test cases via `exec`, and `abstain` checks fail-closed markers.
- **Programming**: If the runner has a scoring bug (or accidentally rewards the wrong format), an independent re-grade using `score_lib.py` catches it and proves the true score. In GTI, `int` cases extract integers via regex, `yesno` checks yes/no, `contains` does case-insensitive substring match, `prog` executes generated Python code against test cases via `exec`, and `abstain` checks fail-closed markers.
- **Source page**: [08-Testing-CTest-Gates-and-Certification.md](08-Testing-CTest-Gates-and-Certification.md)

### Why it matters
- **Casual**: `"123"` (string literal of three ASCII characters `0x31 0x32 0x33`) is **not** the number `123` (`0x7B` integer)! To add them mathematically you must convert string digits to integer (`atoi` or `gv_u64`) first; otherwise `"1" + "2"` in Python concatenates strings into `"12"`, not `3`! (String concatenation `+` vs integer addition `+` operator overloading by type!)
- **Programming**: `"123"` (string literal of three ASCII characters `0x31 0x32 0x33`) is **not** the number `123` (`0x7B` integer)! To add them mathematically you must convert string digits to integer (`atoi` or `gv_u64`) first; otherwise `"1" + "2"` in Python concatenates strings into `"12"`, not `3`! (String concatenation `+` vs integer addition `+` operator overloading by type!)
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Why it matters for FG064
- **Casual**: reading an 8 GB GGUF file with `ReadFile` into a single `malloc(8GB)` buffer uses **8 GB of RAM** and fails on a 4 GB machine. Mapping it with `mmap` lets the OS page only the active model layers in and out — keeping **RSS bounded** even for files bigger than physical RAM!
- **Programming**: reading an 8 GB GGUF file with `ReadFile` into a single `malloc(8GB)` buffer uses **8 GB of RAM** and fails on a 4 GB machine. Mapping it with `mmap` lets the OS page only the active model layers in and out — keeping **RSS bounded** even for files bigger than physical RAM!
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### Why logits matter
- **Casual**: comparing logits directly (logit parity, `max absolute logit diff < 1e-3` in FG076) is a **stricter, cleaner mathematical check** than comparing final sampled tokens — two models with slightly different weights might pick the same top token but have slightly different confidence scores.
- **Programming**: comparing logits directly (logit parity, `max absolute logit diff < 1e-3` in FG076) is a **stricter, cleaner mathematical check** than comparing final sampled tokens — two models with slightly different weights might pick the same top token but have slightly different confidence scores.
- **Source page**: [06-AI-Models-GGUF-and-Quantization.md](06-AI-Models-GGUF-and-Quantization.md)

### Why this is NOT a RawrXD crash
- **Casual**: A debugger **debuggee** is a *child test program* (`source_debuggee.cpp`) intentionally designed to trigger an AV inside a function named `crash` so we can verify the debugger catches it, reports registers/stack/memory, and does not lose control. The debugger host stays alive.
- **Programming**: A debugger **debuggee** is a *child test program* (`source_debuggee.cpp`) intentionally designed to trigger an AV inside a function named `crash` so we can verify the debugger catches it, reports registers/stack/memory, and does not lose control. The debugger host stays alive.
- **Source page**: [04-Debugger-Exceptions-and-Processes.md](04-Debugger-Exceptions-and-Processes.md)

### WIP / TBD / TODO / FIXME / XXX / HACK
- **Aliases**: WIP, TBD, TODO, FIXME, XXX, HACK
- **Casual**: WIP sounds like "whip"; TBD = "to be determined".
- **Programming**: Markers in code or tickets: - **WIP** = Work In Progress (unfinished branch/commit, not ready to merge/release). - **TBD** = To Be Determined (decision/value not chosen yet). - **TODO** = task still to do later (often placeholder incomplete functionality — audits grep `TODO`/`FIXME` to find unfinished work!). - **FIXME** = broken code/bug that **must** be fixed (stronger urgency than TODO). - **XXX / HACK** = warning that code is a messy hack/kludge (works under limited conditions, poorly engineered and fragile).
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Workflow
- **Casual**: ordered series of steps to accomplish a user goal (open repo → edit file → run tests → fix → commit — FG175 "Daily-use workflows pass").
- **Programming**: ordered series of steps to accomplish a user goal (open repo → edit file → run tests → fix → commit — FG175 "Daily-use workflows pass").
- **Source page**: [13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md](13-Crucial-State-Distinctions-and-Everyday-Programming-Words.md)

### Write-Ahead Log (WAL) / Journal
- **Aliases**: WAL, write-ahead logging, journal, journaling file system
- **Casual**: A journal is a personal diary; a log is a cut tree trunk.
- **Programming**: Before modifying the main database/state structure in place, you first **append a record of what you are about to do to a separate log file on disk and flush it** (`fsync`/`FlushFileBuffers`). If the process crashes halfway through the in-place update, on restart you **replay or redo** the log (or undo incomplete transactions using abort records) to recover a consistent state.
- **Example**: SQLite famously uses WAL mode. In RawrXD, `transaction_journal.cpp` and `genesis_session` (which saves a `.journal` of engine commands in `gv3_session` and replays them to verify before appending!) implement journaling: *"A session is a journal of the commands that changed engine state... only if every command succeeds, appends that script's changes."*
- **Source page**: [05-RAMF-Persistence-and-Context.md](05-RAMF-Persistence-and-Context.md)

### x64 Calling Convention (Windows / MSVC)
- **Aliases**: Microsoft x64 ABI, `__fastcall`, Win64 ABI, 32-byte shadow space, home space
- **Casual**: A "convention" is a large meeting of fans or professionals (like Comic-Con!).
- **Programming**: The rules for how compiled x64 Windows functions pass arguments, return values, and preserve registers. First four integer/pointer arguments go in `RCX`, `RDX`, `R8`, `R9` (fifth+ on the stack). Floating-point first four go in `XMM0`–`XMM3`. Return value goes in `RAX` (or `XMM0` for floats). Volatile (caller-saved) registers: `RAX, RCX, RDX, R8, R9, R10, R11, XMM0–XMM5`. Nonvolatile (callee-saved) registers — **must be restored before `RET`** if a function modifies them: `RBX, RBP, RDI, RSI, R12, R13, R14, R15, XMM6–XMM15`.
- **RE / Low-level**: If hand-written `.asm` code (like `genesis_main.asm`) modifies `RBX` or `R12` without saving/restoring it (`push rbx` ... `pop rbx`), the C/C++ caller that called it will crash mysteriously later because its saved variable in `RBX` got clobbered!
- **Example**: Shadow space (home space): before executing `CALL`, `RSP` must be 16-byte aligned *after* the return address push, and the caller must reserve 32 bytes (`sub rsp, 40` = 32 shadow + 8 alignment → after call return push = 16-aligned) so the callee can spill `RCX, RDX, R8, R9` if needed. Missing shadow space causes crashes in Windows API calls that use SSE (`movaps`) instructions on stack memory!
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)

### Yak shaving
- **Casual**: doing a long chain of trivial, annoying prerequisite side-tasks ("you wanted to fix a page-2 bug, but first you had to fix a broken linker path, which needed a missing header, which needed finding the right vcvars script...") that seem unrelated to your original goal. Named from MIT/1950s folklore about herding yaks.
- **Programming**: doing a long chain of trivial, annoying prerequisite side-tasks ("you wanted to fix a page-2 bug, but first you had to fix a broken linker path, which needed a missing header, which needed finding the right vcvars script...") that seem unrelated to your original goal. Named from MIT/1950s folklore about herding yaks.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Yellow / Amber
- **Casual**: warnings present, or uncertain/partially passing status.
- **Programming**: warnings present, or uncertain/partially passing status.
- **Source page**: [11-Slang-Shorthand-and-Chat-Lingo.md](11-Slang-Shorthand-and-Chat-Lingo.md)

### Zero-CRT / Freestanding
- **Aliases**: `/NODEFAULTLIB`, freestanding, no-CRT, zero-CRT native core
- **Casual**: "Zero calories" or "freestanding house" (not attached to another building).
- **Programming**: Building native code without linking the C standard library runtime. Every memory, string, and formatting helper (`gv_alloc`, `gv_copy`, `gv_len`) must be provided by your own code or compiler intrinsics, and floating-point conversion/CRT startup do not exist automatically.
- **Example**: `FG056 — Zero-CRT native core builds` and our `genesis.exe` build (`/NODEFAULTLIB` + `kernel32.lib` only). This is why engine files cannot call `wcscmp`, `strlen`, or `printf` — they would cause `LNK2019` unresolved externals at link time!
- **Source page**: [02-Reverse-Engineering-and-MASM.md](02-Reverse-Engineering-and-MASM.md)
