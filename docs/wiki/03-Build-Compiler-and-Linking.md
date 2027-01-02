# 03 — Build, Compiler & Linking (MSVC, CMake, ml64, Ninja/MSBuild)

Many build errors look like cryptic code soup (`C2065`, `LNK2019`, `D8036`, `MSB8066`). Each one is a short message from a specific stage of a **four-stage pipeline**:

```
Source files (.c / .cpp / .asm)
   │  1. Compiler frontend (cl.exe compiles C/C++; ml64.exe assembles .asm)
   ▼
Object files (.obj) — machine code per file, with unresolved external references
   │  2. Linker (link.exe via "cl ... /link" or direct "link ...")
   ▼
Executable or Library (.exe / .dll / .lib) — resolves symbols, adds import tables
   │  3. Build orchestrator (CMake + MSBuild/MSBuild/Ninja + CTest for tests)
   ▼
Built, tested artifacts (bin/Release/*.exe, test results)
```

Knowing which stage failed tells you immediately what to fix:
- **`error C...` / `ml64 error A...` / `Command line error D...`** = **Compiler** stage (or `cl` flag error). Happens *per file* before linking.
- **`error LNK...` / `fatal error LNK...`** = **Linker** stage. Compilation of all files succeeded! The linker just couldn't find definitions (`LNK2019`), found duplicates (`LNK2005`), or couldn't open a `.lib` file (`LNK1181`).
- **`MSB...` (MSBuild)** or **`ninja:` errors** = **Build orchestrator** wrapping compile/link steps. Usually the real error is in the `cl` or `link` lines right above.

---

## Compiler Flags Explained (`cl` slash-style options)

| Flag | Meaning | Casual-sounding confusion |
|---|---|---|
| `/TC` | Compile **all** specified files as **C** (even `.cpp` or `.asm` — never pass `.asm` to `cl /TC` or it fails!) | `TC` ≠ Target Compiler |
| `/TP` | Compile all specified files as **C++** | |
| `/c` | **Compile only** — produce `.obj` files, do **not** invoke linker | `/c` vs `-c` (Clang/GCC also use `-c`) |
| `/Fo<path>` | Output `.obj` **file or directory** path | **Gotcha**: With multiple source files, `/Fo` **must end with a backslash** (`/FoE:\dir\`). Otherwise `cl` emits `D8036 : '/Fo...' not allowed with multiple source files` (it thinks you want all files written to one file!) |
| `/Fe:<path>` | Output **executable/DLL** name (e.g. `/Fe:prog.exe`) | Only used when linking |
| `/I <dir>` | **Include directory** search path for `#include` | |
| `/O2` | **Optimize** for maximum speed (Release) | `/Od` = disable optimization (Debug — keeps variable addresses stable for debugging!) |
| `/Zi` / `/Z7` | Generate **PDB debug information** (`/Zi` separate `.pdb`, `/Z7` embedded in `.obj`) | `/Zi` + `/DEBUG` at link produces symbols for the debugger |
| `/W3` `/W4` `/WX` | **Warning level** 3 or 4; `/WX` = treat **warnings as errors** | `/WX` turns a warning about unused parameters into a hard build failure! |
| `/GS` / `/GS-` | Stack buffer security check cookies (`/GS` on by default; `/GS-` disables) | `/GS-` saves tiny overhead in zero-CRT code that can't link `__security_check_cookie` CRT routine |
| `/Gs1000000` | Stack probe granularity threshold | |
| `/Zl` | Omit default `.lib` names from `.obj` (so linker does not auto-link CRT libs!) | Essential for zero-CRT builds |
| `/fsanitize=address` | Enable MSVC **AddressSanitizer (ASAN)** memory error instrumentation | Requires linking ASAN runtime (`LIBVCASAN`) + CRT + `kernel32.lib`, and `link` must be run properly (direct `link` or `cl ... /link` after `/link`) |

---

## Linker Flags (`/link` separates compiler flags from linker flags)

In `cl file.c /link kernel32.lib /OUT:foo.exe`:
- Everything **before** `/link` goes to `c1`/`c2` (compiler).
- Everything **after** `/link` goes to `link.exe` (linker).
- If you run **`link.exe` directly**, there is **no `/link` switch** — pass `kernel32.lib`, `/OUT:...` directly (writing `/link` to `link.exe` directly causes `LNK1104` or bad switch errors!).

Common linker flags:
- `/NODEFAULTLIB` (or `/nodefaultlib:libcmt.lib`): ignore `.obj`-embedded default library requests — used for zero-CRT builds so CRT never sneaks in.
- `/SUBSYSTEM:CONSOLE` vs `/SUBSYSTEM:WINDOWS`: console app has a console window; Windows GUI app uses `WinMain` entry without allocating a console unless one is attached.
- `/INCREMENTAL:NO` and `/DEBUG`: generate full PDB debug info without incremental linking padding.

---

## MASM (`ml64.exe`) Flags

- `ml64 /nologo /c /Fofoo.obj foo.asm` — assembles `.asm` into `.obj`.
- `INCLUDE` / `INCLUDELIB` in `.asm` vs `EXTERNDEF` — `EXTERNDEF func:PROC` declares an external function so the `.asm` file can `call func`; the linker resolves `func` against `.obj`/`.lib` files at link time.

---

## CMake Vocabulary

- **Generator**: what build system CMake writes files for — Visual Studio 2022 (`MSBuild`) vs Ninja.
- **Configuration** (`Debug` / `Release` / `RelWithDebInfo`): MSVC Visual Studio generators are **multi-config** — you must pass `--config Release` to `cmake --build` and `-C Release` to `ctest`. Without `-C Release`, CTest looks for executables in `Debug/` paths! (In our session, `ctest -N -V` without `-C Release` printed `NOT_AVAILABLE` for `Debug` paths that weren't built, even though all 105 tests passed with `ctest -C Release` because the `Release` executables were built!)
- **Target**: an output artifact CMake knows how to build (`add_executable(genesis ...)`, `add_library(rawrxd_genesis_v3 ...)`).
- **`EXCLUDE_FROM_ALL`**: a target property meaning `cmake --build` (with no `--target`) **skips building this target by default** unless you explicitly name it (`--target RawrXD_LSPServer`) or another target depends on it. FG041 explicitly cites LSP server being `EXCLUDE_FROM_ALL`.
- **`AUTOMOC`** (Qt): CMake automatically runs Qt's Meta-Object Compiler on headers with `Q_OBJECT`.
- **`CMakeCache.txt`**: file storing cached configure variables. Changing compilers or many paths in CMake sometimes requires deleting `build/CMakeCache.txt` and reconfiguring ("reconfiguring CMake").
- **Post-build copy rules**: CMake `add_custom_command(TARGET ... POST_BUILD COMMAND ${CMAKE_COMMAND} -E copy_if_different ...)` — explains why a binary built in `genesis/Release/genesis.exe` may be copied beside `RawrXD-Win32IDE-Native.exe` (and why there are multiple `genesis.exe` copies on disk!).

---

## Build Error Decoder Ring (Real Codes Seen in Our Work)

| Error code | Stage | Plain-English meaning | Real example from this machine |
|---|---|---|---|
| `C2065: 'intent_code': undeclared identifier` | Compile | You used a variable name that isn't declared/visible in this function's scope | `intent_code` was local to `gv3_context_ask`, not a parameter of `score_fact` — fixed by adding it as a parameter |
| `C2117: 'junk': array bounds overflow` | Compile | String literal (plus its `0` NUL terminator) is bigger than the `char arr[N]` size you wrote | `const char junk[48] = "CORRUPT...47chars..."` (49 bytes needed > 48). Change to `const char junk[] = "..."` and let C compute size |
| `C4996: 'strcpy' ... unsafe` | Compile (warning) | MSVC warns C-style `strcpy` can overflow buffers unless you use `strcpy_s` or define `_CRT_SECURE_NO_WARNINGS` | Warning became non-fatal with `/wd4996` on the test harness; engine C code is compiled zero-CRT so never calls `strcpy` |
| `C2275: 'QByteArray': expected expression instead of type` | Compile | Casting or template syntax confused MSVC parser | In copilot instructions: `std::function` with const-ref template parameters → use function pointer / `void*` |
| `C2143: syntax error: missing ')' before '*'` | Compile | Missing type definition — e.g. `wchar_t` used in a `.c` file without `#include <wchar.h>` | `ramf_skill_stubs.c` used `const wchar_t *path` without including `<wchar.h>` |
| `C1083: Cannot open source file` | Compile | File path passed to `cl` does not exist | Tried to compile `gv3_rt.c` when runtime is actually `gv3_rt.asm` |
| `C4142: benign redefinition of type` | Compile warning | Typedef declared twice with identical type (with `/WX` becomes an error!) | `gv3_context_stats_kv` duplicate declaration removed |
| `LNK2019` / `LNK2001`: unresolved external symbol | Link | Compiler generated a call to symbol `X`, but none of the `.obj` or `.lib` files you linked define `X` | Missing `extern "C"` around C headers (expects C++ mangled names); missing `gv3_rt.obj` (`gv3_copy_bytes` etc.); missing `kernel32.lib` (`__imp_CreateFileW`) |
| `LNK2005`: symbol already defined | Link | **Two** `.obj` files define the exact same function/global variable | `libvcruntime.lib(memcpy.obj)` and `gv3_rt.obj` both define `memcpy` when linking CRT code with zero-CRT `gv3_rt.obj`! Fix: compile the C runtime-free objects without CRT in test harness or use `/FORCE:MULTIPLE` only when intentional (warning `LNK4006` is the non-fatal warning version) |
| `LNK4006`: warning — already defined, second definition ignored | Link | Same duplicate symbol as `LNK2005`, but benign | `gv3_bd_model.obj : warning LNK4006: memcpy already defined in gv3_rt.obj` (harmless here) |
| `LNK1120`: N unresolved externals | Link | Summary line: there are `N` `LNK2019` errors total | "fatal error LNK1120: 130 unresolved externals" just means fix the 130 missing symbols/libraries, not 130 separate root causes |
| `LNK1181`: cannot open input file | Link | Linker could not find or open a `.lib` or `.obj` file you told it to link | Bad path `C:\PROGRA~2\WINDOW~4\10\lib\...` (wrong `~1` DOS 8.3 short name) or `F:\rawrxd\kernel32.lib` 1,548-byte stub |
| `LNK1104`: cannot open file | Link | Could not open output binary — often because the `.exe` is **still running** and Windows has it locked, or permission denied | When running tests from `F:\rawrxd\build` while an instance of the target `.exe` is still alive in the background |
| `D8036`: `/Fo` not allowed with multiple source files | `cl` driver | Multiple source files given with `/Fo` that doesn't end in `\` (directory separator) | `/FoE:\rawrxd_build_tmp\asan_` (prefix form without trailing backslash is rejected when multiple files are compiled at once — either compile one-by-one or pass `/FoE:\dir\`) |
| `LNK4302`: warning — add `/DEBUG` for better ASAN reporting | Link warning | ASAN symbolization works better with PDBs | |

---

## Structured entries

### Linker vs Loader (Dynamic Linker)
- **Aliases**: link.exe, linker, loader, Windows loader
- **Casual**: A link is a piece of a chain, or a link on a web page.
- **Programming**: **Linker** (`link.exe`) runs at **build time** on your machine — combines `.obj` files and `.lib` libraries into a single `.exe` or `.dll` on disk. **Loader** (Windows OS loader, `ntdll.dll` Ldr) runs at **program launch time** on the user's machine — maps the `.exe` and its required `.dll`s into memory, resolves IAT addresses, applies relocations, and jumps to the entry point.
- **Example**: A binary can **link** successfully (`genesis.exe` built!) and still fail to **load** on another PC because a required `.dll` is missing (`0xC0000135` DLL not found) — `LINK_PASS != RUNTIME_REACHED`.

### Unresolved External vs Undeclared Identifier
- **Aliases**: LNK2019, C2065
- **Casual**: "External" = outside, "unresolved" = not solved.
- **Programming**: `C2065 undeclared identifier` means the **compiler** has never even heard of the name inside that `.c`/`.cpp` file (missing `#include` or typo or wrong function scope). `LNK2019 unresolved external` means the compiler **did** see a declaration/prototype for the function (so it compiled the call happily), but the **linker** couldn't find the compiled body anywhere in the `.obj` files or libraries.
- **Example**: Calling `RAMF_Open` with `extern "C"` declaration present compiles cleanly, then fails `LNK2019` if you forget to link `gv3_ramf.obj`!

### Symbol Decorations (`__imp_` prefix)
- **Aliases**: `__imp_` symbol, import thunk, x64 decorated names
- **Casual**: `imp` sounds like a little demon from folklore.
- **Programming / RE**: On x64 MSVC, an imported DLL function is accessed through a function pointer stored in the IAT. The compiler references `__imp_CreateFileW` (pointer to `CreateFileW`) rather than directly jumping to `CreateFileW` code. The **import library** (`kernel32.lib`) provides that pointer variable `__imp_CreateFileW` so `link.exe` fills it via the IAT.
- **Example**: Seeing `unresolved external symbol __imp_CreateDirectoryW` or `__imp_VirtualAlloc` means **you forgot to link `kernel32.lib`** (or linked the wrong minimal `kernel32.lib` stub from CWD)! Seeing `unresolved external symbol __imp_RtlUnwind` or `__imp_OutputDebugStringW` from `libucrt.lib`/`libvcruntime.lib` also means `kernel32.lib` was missing from the link line.

### Reproducibility (Deterministic Build)
- **Aliases**: reproducible build, deterministic build
- **Casual**: Reproduce = make a copy again (like making copies on a photocopier).
- **Programming**: Two clean builds from the **exact same source code, compiler version, and flags** produce **byte-identical** output files (matching SHA-256 hashes).
- **RE / Build**: MSVC embeds timestamps, random PDB GUIDs (`RSDS` signature), and build paths unless `/Brepro` is enabled and `/Zi` path mappings controlled. `FG057 — Build reproducibility` specifically checks `build A hash == build B hash`. Note: **clean reproducibility** (FG059: clean build succeeds from fresh checkout with zero errors) and **bit-for-bit hash reproducibility** (FG057: two builds have identical SHA-256) are **different properties**!

### Incremental Build
- **Aliases**: incremental linking, incremental compilation
- **Casual**: Increment = an increase by a small step.
- **Programming**: Build system checks file modification timestamps and dependency graphs — if you edit only `gv3_context.c`, only that `.c` file recompiles (plus relinking affected binaries); files you didn't touch are reused. **Fresh/clean build** = starting with an empty build folder so nothing is reused (`FG059`).
- **Example**: Our `parity_verify` build of `genesis` rebuilt `gv3_cli.c`, `gv3_context.c`, `gv3_mind.c` in ~8 seconds because MSBuild did an incremental build of unchanged dependencies.

### EXCLUDE_FROM_ALL
- **Aliases**: exclude from all, default build skip
- **Casual**: Excluded = left out of a group.
- **Programming**: CMake target flag preventing a target from being built when running a plain full build (`cmake --build build`), even though it **is** registered in CMake and **can** be built by explicitly asking for `--target <name>`.
- **Example**: `FG041` mentions `src/rawrxd_LSPServer.cpp` (LSP server) marked `EXCLUDE_FROM_ALL` — meaning default build misses it, and tests depending on its output will fail `LNK` or missing-executable unless explicitly built or included.

### MOC (Meta-Object Compiler) — Qt
- **Aliases**: Qt MOC, AUTOMOC, moc.exe
- **Casual**: Moc sounds like a café drink (mocha)!
- **Programming**: Qt-specific tool that scans headers for `Q_OBJECT` and generates extra C++ code for Qt's signal/slot meta-object system. Not part of standard C++ or MSVC.
- **Example**: Our native `RawrXD-Win32IDE-Native` uses pure Win32 (`CreateWindowEx`), not Qt `QMainWindow` — which directly addresses FG031's note that `src/agentic_ide.cpp` uses Qt (`QMainWindow`), contradicting the native Win32 claim.

### MSVC vs Clang vs GCC vs MinGW
- **Aliases**: cl.exe, clang-cl, gcc, mingw
- **Casual**: "Clang" is the ringing sound of metal hitting metal. "GCC" sounds like initials.
- **Programming**: Four C/C++ compilers with **incompatible command-line flags, ABI conventions, and binary formats** unless configured carefully:
  - **MSVC (`cl.exe`)**: Windows native ABI, `.lib`/`.obj` COFF files, flags start with `/` (`/W4`, `/EHsc`), assembles via `ml64`. The only one that compiles MASM `.asm` directly with `ml64` for Windows.
  - **Clang (`clang.exe` or `clang-cl.exe`)**: `clang-cl` accepts MSVC `/` flags and produces MSVC-compatible COFF objects; plain `clang` uses GCC `-` flags (`-O2`, `-Wall`).
  - **MinGW (`gcc.exe` on Windows)**: GCC port using MinGW import libraries — links differently, cannot use MSVC `.lib` files blindly, uses `libkernel32.a` naming.
- **Example**: Never mix `gcc` (MinGW) compiled `.o` files with MSVC `cl` `.obj` files — different name mangling, exception handling, and runtime startup rules cause link failures.

### Exception Handling Flags (`/EHsc`, `/EHa`) in C++ Test Harnesses
- **Aliases**: `/EHsc`, SEH, C++ exceptions
- **Casual**: EH is "eh?" — Canadian interjection.
- **Programming**: MSVC flag telling the C++ compiler to enable C++ `try`/`catch` exception handling with stack unwinding (`/EHsc` = C++ exceptions only, `extern "C"` functions assumed not to throw). Pure C (`/TC`) doesn't use `/EHsc` at all.
- **Example**: Our `ramf_fg_tests.cpp` compiled with `/EHsc` and linked CRT (`std::vector`, `std::string`, `<thread>`), while the engine's `gv3_ramf.c` compiled `/TC` with **no** C++ exceptions — matching the project convention "all operations return structured results, never throw".

### Compiler Pass vs Code Pass
- **Aliases**: compiler pass, two-pass assembler, optimization pass
- **Casual**: Pass = pass the salt, or pass a test.
- **Programming**: One complete traversal of an intermediate representation by the compiler to perform a specific transformation or analysis (constant folding pass, register allocation pass). **Multi-pass assembler**: first pass computes all label addresses (instruction lengths known), second pass emits bytes with resolved offsets.
- **Example**: Forward references in MASM (`jmp ForwardLabel` before `ForwardLabel:`) are resolved across passes — that's why `ml64` can jump forward to labels defined 50 lines later in the file.

### ABI vs API
- **Aliases**: ABI (Application Binary Interface), API (Application Programming Interface)
- **Casual**: They sound almost identical when spoken quickly ("ay-bee-eye" vs "ay-pee-eye") and people confuse them constantly.
- **Programming**:
  - **API**: Source-code level contract — function names, parameters, structs written in header files (`.h`) so you can `#include` and write code against them.
  - **ABI**: Binary machine-code level contract — how arguments land in registers or on the stack, struct byte layout/alignment/padding, name mangling, exception unwind metadata, calling conventions. Two compilers can share an **API** (same `.h` compiles!) yet break **ABI** at link/runtime!
- **Example**: `hx_expert_abi.h` and `FG154` HexMag `HX_EXPERT` ABI define the exact binary struct layout of experts so separately-compiled `.asm` and C++ modules can pass structs safely.

### Artifact vs Object vs Target
- **Aliases**: artifact, build artifact, object file, `.obj`
- **Casual**: Artifact = an ancient vase or tool found by archaeologists; Object = a physical thing you can touch (chair, cup).
- **Programming**: Build **artifact** = any file produced by a build (`.exe`, `.dll`, `.lib`, `.pdb`, `.obj`, `.spv`, log files, test XML results). **Object file (`.obj`)** = compiled machine code for one translation unit before linking.
- **Example**: Reconciling FG052/FG172 ("every CTest-registered test has a built executable") means checking that test **artifacts** (`.exe` files) exist on disk for registered CTest test names — not just that CMake `.vcxproj` target files exist.

### Static Link vs Dynamic Link
- **Aliases**: static linking, dynamic linking, `/MT` vs `/MD`
- **Casual**: Static = unmoving electricity; Dynamic = energetic movement.
- **Programming**: **Static link** copies library code directly into your `.exe` (e.g. `/MT` links `libcmt.lib` in so no `MSVCRT.dll` needed, or linking a static `.lib` into `genesis.exe`). **Dynamic link** only records "need function X from DLL Y" and loads `Y.dll` at runtime (`/MD` links `msvcrt.lib` → needs `MSVCRT.dll`/`ucrt` at runtime).
- **Example**: `genesis.exe` statically links `rawrxd_genesis_v3.lib` (its own engine code) and dynamically links only `KERNEL32.dll`. That is why `genesis.exe` runs even on a PC with no MSVC redistributable installed!
