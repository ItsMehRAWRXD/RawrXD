# 13 — Crucial State Distinctions & Everyday Programming Words

This page covers words that people use interchangeably in casual conversation but which are **strictly different states in software** — mixing them causes bugs like false test passes, corrupted files, or wrong gate certifications.

---

## 1. NULL vs Empty vs Zero vs Blank vs Missing vs Abstain

In casual speech: *"It's empty!"*, *"There are zero!"*, *"It's blank!"*, *"Nothing there!"* all sound like the same thing. In code, they are **five different things**:

| State | C / C++ value | Python value | What it actually is | Example pitfall |
|---|---|---|---|---|
| **NULL / nullptr** | `nullptr` (`0x0` pointer) | `None` (for "nothing here") or `0` pointer via ctypes | **No address at all** — no object exists. Dereferencing it (`*p`) crashes with `0xC0000005`! | Calling `strlen(nullptr)` segfaults/AVs because `strlen` tries to read bytes from address `0`. Always check `if (p)` before `*p`! |
| **Empty string** | `""` (pointer to one byte `0x00` — **a real, valid memory address!**) | `""` | A **real string** whose length is **0**. It is safe to read (`strlen("") == 0`, `strcmp(p, "") == 0` works!) and safe to dereference `p[0]` (it is `'\0'`). | `if (!p)` is **false** for `""` because `p` is non-null! Use `if (!p || !p[0])` to check "null OR empty". In `run_genesis.py`, empty `payload` is treated as unhandled and falls back to `mind ask`. |
| **Zero** (`0`) | integer `0` | `0` | A valid **numeric value** — very different from "no value"! In a math problem asking `what is 5 - 5`, `0` is the **right answer**, whereas `NULL` or abstention is **wrong**. | `if (score == 0)` conflating `score == NULL`. In C `!0` is `1` (true), so `if (!0)` is true — zero is falsy in `if` conditions! |
| **Whitespace / Blank string** | `"   "` (string of spaces) | `" "` | A string of length > 0 containing only space/tab/newline characters (`isspace`). Not `NULL`, not `""` (`strlen(" ") == 1`!). | `if (strlen(s) > 0)` is **true** for `" "` — you must check `isspace` to detect blank-only input. |
| **Uninitialized memory** | `int x;` (local stack variable never assigned!) or `char buf[100];` | N/A (Python raises `UnboundLocalError`!) | Variable exists on the stack, with a valid address, containing **whatever leftover random bytes were left by a previous function call** (not necessarily `0` and not `NULL`!). | Assuming `int count;` starts at `0` — it contains garbage like `2130567168` until you write `int count = 0;`. C++ `vector<T>` zero/value-initializes elements, but raw stack arrays and `new T` without `()` do **not**! In `gv_alloc` (`VirtualAlloc` with `MEM_COMMIT | MEM_RESERVE`) memory **is guaranteed zero-filled by Windows**, which is why `gv3_context.c` can rely on freshly allocated pages being zeroed without manual `memset` — except when reusing an already allocated block like `s->img` arena or `fact_ht` without `gv_zero`! |

### `Undefined` vs `Undeclared` vs `Uninitialized` vs `Unknown` vs `Unsupported`

Four words starting with "un-" that sound similar in conversation:

| Term | Exact compiler/engineering meaning | Real error / log example |
|---|---|---|
| **Undeclared identifier** | The compiler has **never seen this name** in the current scope — no prototype, no `extern`, no local variable declaration. | MSVC `error C2065: 'intent_code': undeclared identifier` — you referenced `intent_code` inside `score_fact` without declaring a parameter or local named `intent_code`. |
| **Undefined reference / Unresolved external** | Compiler **saw a declaration** (knows the signature/prototype of the function so it compiled the `call`), but at link time no `.obj` or `.lib` contained the **body** (definition) of that symbol. | Linker `error LNK2019: unresolved external symbol RAMF_Close referenced in function main`. Also "undefined behavior" (UB) in C = C standard imposes **no requirements** on what happens (out-of-bounds read, signed integer overflow, modifying string literal) — program might crash, work by accident, or corrupt silently! |
| **Uninitialized** | Variable is **declared** and allocated storage, **but never given an initial value** before being read. | `int x; return x;` — `x` holds leftover garbage bits from stack. MSVC warning `C4700: uninitialized local variable 'x' used`. |
| **Unknown / Unhandled** | Input/query or runtime request is **valid syntax** but refers to something the engine has **no knowledge/rule for** — must trigger **abstention / fail-closed** rather than guessing. | `FAIL_CLOSED unknown unit Bzuak.` for `1 Bzuak in Xzgjr` (GTI `abstain` category expects this exact safe refusal!). Or Mind `unknown mind request` when bare utterance falls through to `gv3_mindx_run` returning `GV3_ARGS` (which we fixed to route to `ask_nl` instead!). |
| **Unsupported** | Capability is deliberately **not implemented/supported** in this version/configuration — also used as a ledger status label. | `UNSUPPORTED` in `build_fg180_ledger.py` `UNSUPPORTED` dict (which can become **stale** and contradict newer source code — always re-verify against live tests!). |

---

## 2. Everyday Words With Sharp Meanings in Code

### `Literal` (Literally vs String Literal vs Literal Value)
- **Casual**: Literal means *exactly, actually* ("he took my words literally" — the opposite of figurative/metaphorical!).
- **Programming**: A **literal** is a fixed value written directly in source code itself — `"hello"` is a **string literal**, `42` is an **integer literal**, `0xFF` is a **hex integer literal**, `3.14` is a **float literal**, `true` is a **boolean literal**, `nullptr` is a pointer literal, `L"wide"` is a wide-character string literal.
- **Why it matters**: `"123"` (string literal of three ASCII characters `0x31 0x32 0x33`) is **not** the number `123` (`0x7B` integer)! To add them mathematically you must convert string digits to integer (`atoi` or `gv_u64`) first; otherwise `"1" + "2"` in Python concatenates strings into `"12"`, not `3`! (String concatenation `+` vs integer addition `+` operator overloading by type!)

### `Constant` vs `Literal` vs `Magic Number` vs `Macro`
- **`const` variable** (`const u32 MAX = 80;`): named variable whose value cannot be modified after creation.
- **`#define` macro** (`#define CX_WORD 80u`): preprocessor name replaced by literal text `80u` before compilation — not a variable, has no address, and `sizeof(CX_WORD)` works on the literal `80u`.
- **Named constant vs magic number**: `page_tok_limit = 4096` with a named constant `CONTEXT_PAGE_TOKENS` is self-documenting; scattering `4096` and `80` as unnamed numbers everywhere is "magic numbers" (`CX_SENT_MAX` 4096, `CX_WORD` 80).

### `Method` vs `Function` vs `Procedure` vs `Routine` vs `Subroutine`
- **Casual**: Method = a way/system of doing something ("teaching method"); Function = a purpose ("the function of a hammer"); Procedure = a hospital surgery operation ("a medical procedure"); Routine = daily morning routine (brushing teeth every day); Subroutine = routine inside routine?
- **Programming**: All of them are **callable blocks of named code** — the difference is mostly historical/language convention:
  - **Function**: block that returns a value (`int add(int a, int b)` returns `int`).
  - **Procedure / Subroutine**: block called to do work that traditionally returns **no** value (`void`). In Pascal/BASIC/Fortran and FORTRAN people say subroutine/procedure. In x86 assembly every `CALL`ed block is informally called a subroutine/procedure/function regardless of return value (if it returns anything, it's in `RAX` by convention!).
  - **Method**: a function **bound to an object/class** (`idx.add_record(...)` — its first hidden argument in C++ is `this` pointer pointing to `idx`!). A C++ "member function" is a method.
  - **Lambda / Closure**: an anonymous inline function value you can pass around like data (defined right at the call site with `[&](args) { ... }` syntax — in our `ramf_fg_tests.cpp` lambdas `[&]() { ... }` captured variables by reference to run threads).

### `Parameter` vs `Argument` (Yes, They Are Subtly Different!)
- **Casual**: Parameter = boundary or limit setting ("parameters of the debate"); Argument = verbal fight or disagreement between two people ("they had an argument"!).
- **Programming**: Both refer to inputs passed to a function, with a precise distinction:
  - **Parameters**: the **names/placeholders in the function definition** — in `void greet(const char *name)`, `name` is the parameter.
  - **Arguments**: the **actual values you pass at the call site** — in `greet("Alice")`, `"Alice"` is the argument.
  - In everyday programmer speech people use them interchangeably, which is fine 95% of the time — until someone says *"variadic arguments"* (`args` list in `main(int argc, char **argv)` — `argc` = **arg**ument **c**ount, `argv` = **arg**ument **v**ector!).
- **Formal parameter vs actual argument**: formal parameter = `x` in definition; actual argument = `42` in call.

### `Call` vs `Invoke` vs `Execute` vs `Run` vs `Dispatch`
- **Casual**: Call = phone call or shout; Invoke = invoke spirits in a magic ritual ("invoke the dark powers"); Execute = carry out a legal execution or plan ("execute the mission"); Run = jog in the park; Dispatch = dispatch couriers to deliver packages.
- **Programming**: All mean *"start running a function/command"* — with flavor differences:
  - **Call**: `foo()` in source code. Call stack = history of nested calls.
  - **Invoke**: invoke a method dynamically via reflection or pointer handle (`Invoke-Expression` in PowerShell — **security caution**: `Invoke-Expression` (`iex`) executes a string as PowerShell code, so passing untrusted strings to `iex` is command injection!).
  - **Execute**: run instructions/binary (`executable` = `.exe` file that can be executed by the OS). **Executable file** = program binary, as opposed to source file.
  - **Dispatch**: indirect routing of a request/command to the right handler function based on type, command string, or opcode — e.g., `Gv3_RunEarly` and `dispatch` tables (`genesis_query_dispatch`), GUI `WndProc` message dispatch (`DispatchMessage` in Windows!), shader `Dispatch` (`vkCmdDispatch`).

### `Name` vs `Address` vs `Handle` vs `Identifier` (Symbol vs Variable)
- **Casual**: Name = your personal name ("Sarah"); Handle = name handle on a hammer or Twitter username handle (`@username` — social media handles!). Address = street address.
- **Programming**:
  - **Identifier**: legal name token used in code to refer to variables, functions, types (must follow language rules — starts with letter or `_`, no spaces, not a reserved keyword like `int` or `return`).
  - **Keyword / Reserved word**: words that are part of the language grammar itself and cannot be used as variable names (`int`, `return`, `if`, `for`, `switch`, `struct`). Note `context` or `token` are **not** C keywords — they are ordinary identifiers, which is why our structs use them freely!
  - **Namespace**: named container for identifiers preventing naming collisions between libraries (C++ `namespace std { ... }` — without namespaces two libraries both defining `struct Node` collide at link/compile time!). C has no namespaces, which is why C functions are prefixed (`gv_`, `gv3_`, `RAMF_`, `hx_`) — **prefixes are manual C namespaces**!

### `File` vs `Folder` / `Directory` vs `Path` vs `Extension` vs `Drive`
- **Casual**: File = filing a nail, or file paperwork in an office cabinet; Folder = folded paper; Extension = adding an extension room to a house; Directory = phone directory book of names/numbers.
- **Programming**:
  - **Directory**: exact synonym for **folder** (Unix calls it directory `mkdir`, Windows GUI says folder — `CreateDirectoryW` creates a folder!).
  - **Path**: string describing location of a file/folder (`F:\rawrxd\src\asm\genesis\v3\gv3_context.c`). **Absolute path** starts with drive letter or root (`F:\...`, `/...`); **relative path** is relative to the current working directory (`src\asm\...` — `.\` current dir, `..\` parent directory!). Backslash `\` is Windows path separator; forward slash `/` also works in most Windows APIs (and is standard on Linux/macOS).
  - **Extension**: the suffix after the last dot (`.exe`, `.cpp`, `.asm`, `.gguf`) — **just a naming convention** telling humans and default programs what format it is! You can rename `genesis.exe` to `genesis.txt` and it still contains PE executable bytes; running `dumpbin` on it still parses PE headers, while Windows `CreateProcess` won't execute `.txt` by double-click association. Changing a file's extension does **not** convert its contents!
  - **Working directory / CWD**: the default folder a process resolves relative paths against. `F:\rawrxd` CWD caused our `kernel32.lib` stub trap — **always be aware of CWD when running builds and tests!**

### `Link` (Three Completely Different Links!)
1. **Linker link** — joining `.obj` and `.lib` files into an `.exe` (link time).
2. **Hyperlink / URL** — clickable `https://...` link in browser/HTML/markdown (`[text](target)` Markdown link syntax).
3. **Link in a linked list** — pointer `next` connecting one node to the next (`w->next`).

### `Resolution` (Four Meanings!)
1. **Symbol resolution** (linker): matching each undefined symbol reference to its one concrete definition address — failure produces `LNK2019 unresolved external symbol`!
2. **DNS / Name resolution** (networking): converting hostname `github.com` to IP address `140.82.x.x`.
3. **Conflict resolution** (merge / semantic facts): resolving merge conflicts or conflicting facts.
4. **Screen resolution / Time resolution**: screen pixels (`1920×1080`); timer precision (`GetSystemTimeAsFileTime` 100 ns units vs actual OS timer tick resolution of ~15.6 ms or high-res `QueryPerformanceCounter`!).

### `Binding` (Four Meanings!)
1. **Variable binding**: associating a name with a value/storage location (`let x = 5` binds name `x` to `5`).
2. **Late / Dynamic / Early binding**: deciding which function implementation a name/call resolves to at **compile time** (early/static binding) vs **run time** (late/dynamic binding — virtual functions, vtables).
3. **Key binding / Keyboard binding**: mapping a keyboard shortcut (`Ctrl+S`, `F5`) to a command/action in an IDE (FG037 accessibility keyboard navigation!).
4. **GPU resource binding**: attaching buffers/textures to shader binding slots (`descriptor binding = 0`).

### `Key` (Five Meanings!)
1. **Dictionary / map key**: lookup key in `map[key]` (`key` string like `"alpha"` mapped to `TokenID` in `CompactPosting`).
2. **Database primary / foreign key**: unique ID column in a SQL table.
3. **Cryptographic key**: secret bytes used to encrypt/decrypt/sign (AES symmetric key, RSA/Ed25519 public/private key pair). Public key is shareable; private key must never be committed to Git (`AGENTS` / security rule: never commit API keys or secrets to GitHub!).
4. **API key**: secret string token authenticating API requests (`Authorization: Bearer sk-...`).
5. **Keyboard key**: physical key pressed on keyboard (`VK_RETURN` virtual-key code, `VK_CONTROL`, etc. — virtual-key codes are Windows constants for keyboard keys!).

### `Table` (Four Meanings!)
1. **Hash table** (data structure, `std::unordered_map`).
2. **Relational database table** (SQL rows × columns — `CREATE TABLE users (...)`).
3. **Jump table** (compiled `switch` jump table of code addresses in `.rdata` — a reverse engineering staple! `jmp qword ptr [rax*8 + TableRVA]`).
4. **Import / Export / Symbol / Page table**: PE Import Address Table (IAT), Export Address Table (EAT); x86 CPU page tables mapping virtual memory pages to physical RAM frames (page table walk by MMU hardware!).

### `Queue` vs `Stack` vs `Heap` vs `List` (Casual vs Code)
- **List**: Casual = grocery list. Programming = sequence of items (`std::vector` dynamic array list vs linked list — in Python `list` is actually a dynamic contiguous array, **not** a linked list, so `my_list[5]` is instant $O(1)$ indexing whereas linked list `[5]` is $O(n)$!).
- **Array**: Casual = an array of options ("a whole array of colors" meaning wide variety!). Programming = fixed-layout contiguous sequence of same-type elements.

### `Tree` / `Forest` / `Branch` / `Root` / `Leaf` (Recursion & Traversal)
- **Traversal**: visiting all nodes of a tree/graph systematically:
  - **DFS (Depth-First Search)**: go as deep as possible down one branch before backtracking (uses stack/recursion!). Preorder / inorder / postorder traversals differ in when you process the parent vs its children.
  - **BFS (Breadth-First Search)**: explore level by level using a queue (`FG` / Genesis `Genesis_Query` used BFS to print `"Query reached: ..."` paths — `BFS` also collides with **Breadth-First Search** vs `BFS` file system names; and BFS finds shortest paths in **unweighted** graphs (hop count), whereas Dijkstra's algorithm is needed for **weighted** shortest path like GTI route costs!).
  - **Topological sort**: ordering DAG nodes so every node comes after all its prerequisite dependencies — used in build systems (Makefile/CMake dependency order) and task planners (`TaskPlanner` topological order for FG111!).

### `Dead Code`, `Unreachable Code`, `Unused Code` (Three Different Things in Compilers!)
- **Dead code**: code that never affects any program output (compiler optimizer eliminates it as "dead code elimination" — doesn't cause runtime bugs but bloats binary/source).
- **Unreachable code**: statements that **can never be reached** by any execution path because they sit after an unconditional `return` or `throw` or unconditional `jmp` (MSVC warning `C4702: unreachable code`).
- **Unreachable implementation** (FG180 audit metric!): a function/module that **exists in source and might be compiled**, **but no product interface (CLI command, menu item, button, or IPC endpoint) can call/route to it** from a user's action. Different from compiler C4702: `gv3_context_note_turn` in our audit example was compiled into the binary (so it wasn't compiler "dead code" to a linker keeping exports, or it was linked into lib) yet no Mind command ever called it until we added `gv3_context_note_turn(0)` in `gv3_mind.c` — that's a classic **product-unreachable implementation**.

### `Entry Point` vs `Interface` vs `Product Interface Reachability` (Audit Chain Language)
- **Interface**: Casual = face-to-face meeting ("inter-face") or user interface screen.
  - **Programming**: contract surface where two pieces of software meet — GUI window/menu/buttons (user interface **UI**), API functions/CLI flags (programmatic interface **API**), or C++ `abstract interface` class of pure virtual methods (like `IAgenticEngine` with `= 0` pure virtual methods = **interface class** in C++!).
- **Product interface reachability** (from the user's reverse audit chain): Can a real user (clicking a menu in `RawrXD-Win32IDE-Native`, typing a CLI flag into `genesis.exe --...`, or typing a command into a Mind session) actually trigger this implementation? If `xform` or `repair-c` exists in `gv3_mind.c` only reachable via exact cryptic command syntax while the IDE's chat sends raw natural language that gets refused with `"unknown mind request"`, the implementation exists but is **only partially reachable** — the gap is in **intent dispatch / wiring** (`WIRE_ONLY` or `REPAIR_ONLY`), not in writing brand-new algorithms!

### `Reachability` (Two Meanings — Graph Theory & GC vs Product Audit)
- **Graph / GC reachability**: starting from a set of root pointers, can you follow pointers to reach object X? **Reachability analysis** in garbage collection marks objects reachable from roots and frees **unreachable** ones (unreachable = garbage because no pointer can ever find them again!).
- **Product reachability**: whether a user action can reach a feature through the product's exposed commands/UI.
- **CFG reachability** (control flow graph in RE): whether basic block B is reachable along directed edges from entry basic block A.

### `Lifecycle` vs `Workflow` vs `Pipeline` vs `Pipeline` (CPU/GPU!)
- **Lifecycle**: birth-to-death stages of an object/process/session (initialize → run → pause/save → destroy/cleanup). FG001 and `ide_lifecycle` test process lifecycle and graceful shutdown.
- **Workflow**: ordered series of steps to accomplish a user goal (open repo → edit file → run tests → fix → commit — FG175 "Daily-use workflows pass").
- **Pipeline**: sequence of processing stages where output of stage 1 feeds input of stage 2 — **also** a CPU hardware technique (instruction pipelining overlaps fetch, decode, execute, memory access, writeback of multiple instructions simultaneously so throughput increases even though each instruction still takes 5 cycles of latency!). Also Vulkan `VkPipeline` (precompiled GPU state) and CI/CD pipeline (automated build-test-deploy stages).

### `Transaction` vs `Session` vs `Connection` vs `Socket`
- **Socket**: network endpoint representing one end of a two-way communication channel (`IP address` + `port` = `IP:port` socket address — Windows Sockets API is **Winsock** `ws2_32.dll` — `WSAStartup`, `socket`, `bind`, `listen`, `accept`, `connect`). Casual socket = electrical wall socket you plug a cord into!
- **Connection**: established communication channel between client and server sockets (TCP 3-way handshake `SYN` → `SYN-ACK` → `ACK`; `TCP connection` = stateful stream; `UDP` = connectionless datagrams — packets fire-and-forget without guaranteed delivery, TCP guarantees ordered reliable delivery of bytes!). Loopback address `127.0.0.1` (or `localhost`) means traffic stays inside the local machine's network stack — never touches a physical network card or internet! That's why tests for local Ollama (`http://127.0.0.1:11434`) need **local** connectivity only, not internet access.

### `Event` vs `Callback` vs `Signal` vs `Slot` vs `Handler` vs `Listener` (Qt & Win32 & UI)
In event-driven GUI frameworks (`Win32` and `Qt`) these terms overlap heavily:
- **Event**: something happened (`WM_PAINT` window needs redraw, `WM_CLOSE` user clicked X, `WM_LBUTTONDOWN` mouse left click, keyboard `WM_KEYDOWN`, `ReadDirectoryChangesW` file changed event!). In Win32, `CreateEventW` also creates a kernel **synchronization event object** (`SetEvent` / `ResetEvent` / `WaitForSingleObject` — manual-reset vs auto-reset events!) used by threads to signal each other to wake up — different from a UI event!
- **Handler / Event handler**: function written to process an event (e.g., `case WM_CLOSE: ...` inside `WndProc` window procedure!).
- **Callback**: function pointer (or function object) you **pass to** some framework/OS module so that it can "call you back" later when something happens (`SetUnhandledExceptionFilter(myCallback)`, `EnumWindows(myEnumProc, ...)`).
- **Listener**: an object registered to listen/subscribe for specific events (Observer pattern — one publisher event notifies many subscribed listeners, like `WM_SETTINGCHANGE` broadcast).
- **Qt Signal & Slot (specific to Qt, not standard C++)**: Qt's publish-subscribe mechanism connecting signals (`emit patchApplied(...)`) to slots (`onPatchApplied(...)`) via `QObject::connect` — thread-safe queued delivery across threads if connections are `Qt::QueuedConnection`! Remember from `copilot-instructions.md`: signals/slots require `Q_OBJECT` macro and MOC codegen in `QObject`-derived classes; `Q_OBJECT` headers must be added to CMakeLists source list so `CMAKE_AUTOMOC` runs MOC on them!

### `State` vs `Stateless` vs `Stateful`
- **State**: remembered data values at a point in time (like `g_cx` `CxSess` global holding current session's tokens, facts, pages — mutable state).
- **Stateful**: program remembers past interactions (Genesis Mind remembers facts learned in earlier turns — `tell The launch code is 99173` then later `ask What is the launch code?` works because Mind is **stateful**!).
- **Stateless**: each request is processed completely independently with **no memory** of previous requests — HTTP REST APIs are traditionally stateless (server doesn't remember you between HTTP requests unless given a session token/cookie); `genesis --eval "2+3"` is stateless (pure calculation, no `--load`/`--learn` persistence). A `grep` search is stateless; a chat session is stateful.

### `Contract` vs `Invariant` vs `Postcondition` vs `Precondition` (Design-by-Contract Terms)
- **Contract**: Casual = legal paper contract signed by two companies to do business. Programming = formal agreement between caller and function about rules both must obey (function types, valid ranges, what happens on bad input, who owns returned memory and who frees it!).
- **Precondition**: condition that **must be true before** a function is called for it to behave correctly (`RAMF_Rollback` precondition: `s != NULL` and `s->tx == 0` — if `s->tx` is already true it returns `GV3_ARGS` rejecting invalid call).
- **Postcondition**: condition guaranteed true **after** function returns successfully (`RAMF_Write` postcondition: key exists with specified value).
- **Invariant**: condition that remains **true at all times** while an object is in a stable state (e.g., RAMF file invariant: `h->nVersions <= h->maxVersions`, `auditSeq` matches chain, `sum` matches SHA-256 — every atomic publish maintains all invariants so no external observer sees a broken file!). Also loop invariant: condition true before and after each iteration of a loop (used to prove loops correct).

### `Idiom` / `Idiomatic` vs `Literal` vs `Pattern` vs `Anti-pattern`
- **Idiom / Idiomatic**: In English, an idiom is a phrase whose meaning isn't obvious from literal words ("it's raining cats and dogs" — cats and dogs are not falling from the sky! That's an idiom!). In programming, **idiomatic code** means "code written the natural, conventional way in that language" (`xor eax, eax` is the idiomatic assembly idiom for zeroing EAX; `for (size_t i = 0; i < n; ++i)` is idiomatic C loop — `idiomatic` in programming has nothing to do with literal-vs-metaphor speech!).
- **Pattern (Design Pattern / Pattern Matching)**: reusable proven solution template to a recurring software design problem (Singleton, Factory, Observer, Adapter — in our `copilot-instructions.md` "Factory Methods: Use static factory methods with `::ok()` and `::error()` suffixes" is the Factory pattern for constructing result structs cleanly!). Pattern matching (Boyer-Moore byte search or regex matching) is a completely different meaning of "pattern."
- **Anti-pattern**: a common coding/design habit that looks like a solution but causes worse problems in the long run (e.g., using global mutable state without locks, swallowing all exceptions silently and continuing in a corrupt state, or writing duplicate engine implementations for every new interface).

---

## 3. Quick Reference: Words With 3+ Meanings — One-Table Lookup

| Word | Meaning A (Casual / General) | Meaning B (C/C++/Programming) | Meaning C (RE / OS / GPU / AI specific) |
|---|---|---|---|
| **Kernel** | Corn center / nut center | OS core (`ntoskrnl.exe`) | GPU compute function (`quant_dot` kernel) or 3×3 image filter |
| **Context** | Background of story | State struct (`Context`) or thread CPU register struct (`CONTEXT`) | LLM token window (`context_tokens`) or context pages on disk |
| **Token** | Subway/arcade coin or casino chip | Lexer token (`T_IDENT`) or auth credential | LLM subword ID (`token_ids`) or Windows security token (`TokenUser`) |
| **Driver** | Person driving a car | Test driver `main()` (`drv.c`) or compiler driver (`cl.exe`) | Kernel device `.sys` driver (GPU driver) |
| **Shell** | Crab/egg hard outer shell | Command interpreter (`cmd.exe`, `pwsh.exe`) | Shellcode (injected position-independent exploit machine code) |
| **Pass** | Succeed on a test | One compiler/assembly sweep over IR/source | Forward pass through neural network layers (`FG074` 24-layer forward pass) |
| **Commit** | Personal promise | `git commit` snapshot | `RAMF_Commit` transaction publish or `MEM_COMMIT` virtual page backing |
| **Freeze** | Liquid turning to ice | UI hang/freeze ("(Not Responding)") | Immutable golden reference binary ("frozen `782D6800`") |
| **Page** | Sheet of paper in a book | MMU 4 KB memory page (RAM paging) | Context text page of 4,096 tokens (`p_0000001.txt`) or dialog tab page |
| **Gate** | Metal fence gate | Digital logic AND/OR gate (or `Gate` struct) | Acceptance requirement FG001–FG180 (project milestone test) |
| **Expert** | Human specialist | MoE sub-neural-network module | Registered compute provider (`RamfExpert` / `HX_EXPERT`) |
| **Index** | Book back-page index | Integer array position `arr[i]` or DB search index | `.git/index` staging area or `uint32` token vocabulary index |
| **Branch** | Tree limb | Git branch pointer (`codex/...`) | CPU conditional/unconditional jump (`je`, `jmp`) |
| **Scope** | Extent/range of subject | Lexical variable visibility region (`{ ... }`) | Allowed file/action boundary of an audit or sandbox ("out of scope") |
| **Fault** | Personal blame ("my fault") | Hardware/OS exception (CPU interrupt `#PF`, page fault) | Fault injection testing (`deep2_lostseq_failure_injection`) |
| **Address** | Street address on mail | Memory address (`0x7FF...`) | Network IP address (`127.0.0.1`) or `AddressOfEntryPoint` PE header field |
| **Offset** | Compensation or side-road | Byte distance from base (`base + offset`) | RVA (offset from module load base) vs file offset on disk |
| **Link** | Chain link or hyperlink URL | Linker combining `.obj` files | Linked-list `next` pointer link |
| **Key** | Metal house key | Dictionary lookup key or primary DB key | Encryption/API secret key or keyboard key (`VK_*`) |
| **Root** | Underground plant root | Tree root node or filesystem root (`F:\`) | Linux `root` superuser (UID 0) or square root |
| **Leaf** | Plant leaf | Tree node with no children | Leaf function (calls no other functions) |
| **Pool** | Swimming pool | Memory pool / thread pool | Object pool preallocated for reuse |
| **Arena** | Sports stadium | Bump-pointer bulk memory allocator | Arena arena |
| **Heap** | Messy pile of laundry | Dynamic `malloc` memory heap | Binary heap priority-queue data structure |
| **Stack** | Neat pile of plates | LIFO push/pop data structure | CPU call stack (`RSP`) |
| **String** | Twine/cord for tying | Sequence of characters (`char*`, `std::string`, UTF-16) | Instrument string (guitar) — outside computing only |
| **Literal** | Opposite of figurative ("took it literally") | Constant value typed directly in code (`42`, `"abc"`) | Literal translation/exact raw byte interpretation |
| **Virtual** | Almost / near ("virtual certainty") or VR headset | `virtual` function dynamic dispatch | Virtual memory (paging) or Virtual Machine (`VM`) |
| **Static** | Stationary / unchanging | `static` local persistence, file-scope linkage, class-shared member | Static electricity or radio static noise |
| **Volatile** | Chemically unstable/explosive; moody person | C keyword preventing compiler read caching (shared memory/hardware registers) | Volatile stock market prices |
| **Friend** | Close buddy | C++ `friend` keyword granting private member access to another class/function | Social friend only |
| **Union** | Labor union / EU | C `union` overlapping struct fields sharing memory | Set union (`A ∪ B` in math/Python `set_a | set_b`!) — note Python `\|` on two sets is set union, while on integers `\|` is bitwise OR! |
| **Table** | Wooden furniture with legs | Database table or hash table | Jump table (switch dispatch) or page table (MMU translation) |
| **Resolution** | New Year's resolution (personal goal!) | Screen pixel resolution (`1920x1080`) | Symbol resolution (`LNK2019`) or DNS hostname resolution or timer resolution |
| **Binding** | Book cover binding or ski binding | Variable-to-value binding | Key binding (`Ctrl+S`) or late/dynamic function binding or GPU descriptor binding |
| **Contract** | Legal paper agreement | Function pre/postconditions and invariants | "Contract" in smart contracts (blockchain) — unrelated here |
| **Idiom** | Phrase like "raining cats and dogs" | Conventional, natural way to write code in a language (`idiomatic C`) | Language idiom only |
| **Pattern** | Sewing paper pattern or geometric pattern | Design pattern (Factory, RAII, Observer) or byte/regex pattern matching | Attack pattern signature |
| **Literal operator overload vs bitwise XOR** | `^` caret for "raise to power" in math writing (`2^3` meaning $2^3 = 8$!) | In C/C++/Python `^` is **bitwise XOR**, **NOT exponentiation** (`2 ^ 3` in C/Python = `1`, whereas `2**3` in Python = `8` and `pow(2,3)` in C = `8`) | In MASM `^` has operator meanings per assembler syntax — always check language! Math `$` exponents in markdown vs programming code must not be mixed! |

> That last row (`^` for power vs XOR) is one of the **most dangerous math-vs-code collisions** on the planet: writing `2^10` expecting `1024` in C or Python produces `8` (`2 XOR 10 = 8`)! Always use `2**10` in Python, `pow(2, 10)` (or bit shift `1 << 10`) in C/C++.
