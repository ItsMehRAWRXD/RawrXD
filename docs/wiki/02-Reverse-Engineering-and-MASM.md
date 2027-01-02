# 02 — Reverse Engineering & MASM

This page covers binary file formats, x86-64 assembly (MASM), pointers, memory addresses, patching, and low-level Windows internals — with both casual meanings and binary-level meanings.

---

## Numbers & Hexadecimal Cheat Sheet (read this first!)

Reverse engineering uses hexadecimal (base 16) constantly because bytes are 8 bits (`0x00`–`0xFF`).

| Base | How it is written | Example |
|---|---|---|
| Decimal (base 10) | `42`, `4096` | `4096` |
| Hexadecimal (base 16) | `0x...` in C/MASM/debuggers, `h` suffix in MASM (`4096` vs `1000h`!) | `0x10` = **16** decimal (`1*16 + 0`); `0x1000` = **4096** decimal (4 KiB!) |
| Binary (base 2) | `0b...` | `0b11111111` = `0xFF` = `255` |
| Negative signed vs unsigned | `3221225477` (unsigned 32-bit) = `0xC0000005` = `-1073741819` (signed 32-bit) | Same 32 bits! Python prints unsigned or signed differently than C `(int)` casts |

**MASM gotcha**: in MASM (`.asm`), a number starting with a hex letter like `FACEh` or `C0000005h` MUST start with a digit (`0C0000005h` or `0C0000005h` → write `0C0000005h`) otherwise `ml64` thinks it is an identifier name! And `FACEh` ≠ decimal `FACE`.

### Sizes
- **1 byte** = 8 bits = `2` hex digits (e.g. `0x90` is the `NOP` instruction on x86).
- **1 word** (x86 legacy terminology!) = **16 bits (2 bytes)**. That is why MASM `dw` / `.word` = 2 bytes, `dd` = 4 bytes (doubleword), `dq` = 8 bytes (quadword), even though a CPU word on x64 is 64 bits!
- **Nibble** = 4 bits = `1` hex digit. Two nibbles make one byte.

### Size-prefix letters in hex numbers
`KB` = 1,024 bytes (`0x400`) or 1,000 in storage marketing. `KiB` = unambiguously 1,024 bytes (`1 << 10`). `MiB` = `1,048,576` bytes (`1 << 20`). `GiB` = `1,073,741,824` bytes (`1 << 30`).

---

## Structured entries

### PE (Portable Executable)
- **Aliases**: PE file, PE32+, PE image, executable image
- **Casual**: Sounds like "physical education" (gym class) or the letters P and E.
- **Programming**: The standard Windows executable/library binary format (`.exe`, `.dll`, `.sys`), defined by Microsoft.
- **RE**: Structure you parse to find sections (`.text`, `.rdata`), imports, exports, entry point, and load addresses. Starts with `MZ` (`0x5A4D`, "Mark Zbikowski") DOS header, followed at `e_lfanew` by `PE\0\0` signature.
- **Example**: `genesis.exe` is a PE32+ binary. Its DOS stub starts with `4D 5A` (`MZ`), and a reverse engineer reads `e_lfanew` at offset `0x3C` to jump to the real `PE\0\0` header.

### Section (.text, .rdata, .data, .rsrc, .pdata, .xdata, .reloc)
- **Aliases**: PE section, code section, data section
- **Casual**: A part or piece of a newspaper or a body.
- **Programming**: Sub-region of a PE binary with specific permissions and purpose (code vs read-only data vs mutable global data).
- **RE**:
  - `.text` — machine code instructions (read + execute, **not writable** by default — which is why hotpatching memory must change page protection via `VirtualProtect` first!).
  - `.rdata` — read-only data: string literals, constants, import/export tables.
  - `.data` — read/write initialized and uninitialized global variables (`.bss` gets merged into `.data`).
  - `.rsrc` — Windows resources (icons, menus, dialogs, version strings).
  - `.pdata` and `.xdata` — x64 **exception unwinding metadata** (RUNTIME_FUNCTION tables describing function start/end RVAs and how to unwind stack frames for each instruction!). Essential for stack walking and SEH on x64.
  - `.reloc` — base relocation entries applied if image loads at a non-preferred address (ASLR).
- **Example**: Trying to write a patch byte directly into `genesis.exe`'s `.text` section in memory fails with `0xC0000005` unless `VirtualProtect` temporarily adds `PAGE_EXECUTE_READWRITE` — memory layer hotpatching in `model_memory_hotpatch` does exactly this.

### Entry Point (AddressOfEntryPoint)
- **Aliases**: OEP (Original Entry Point), start address, WinMainCRTStartup, mainCRTStartup
- **Casual**: The place you walk into a building.
- **Programming**: First instruction of a program executed when the loader starts it.
- **RE**: On Windows C/C++ programs with CRT, the PE entry point is `WinMainCRTStartup` or `mainCRTStartup` (which initializes CRT globals, runs constructors, then calls your `main`/`WinMain`). In **zero-CRT** programs like `genesis.exe` linked with `/NODEFAULTLIB` and `/ENTRY`, the entry point jumps directly to custom assembly (e.g. `start` in `genesis_main.asm`) with **no CRT initialization** — so you cannot use `malloc`, `printf`, or `strlen` unless your own code provides them!
- **Example**: `genesis.exe` uses zero-CRT entry via `genesis_main.asm` and only imports `KERNEL32.dll` (`dumpbin /imports` check).

### Import vs Export
- **Aliases**: imported symbol, exported symbol, DLL import, DLL export
- **Casual**: Import = bringing goods into a country from abroad; Export = sending goods out of a country.
- **Programming**: Exporting = making a function or variable inside your module callable from outside; Importing = declaring you need a function/variable provided by another module.
- **RE**: An `.exe` imports `CreateFileW` from `kernel32.dll` — the `.exe` only has a placeholder pointer in its **IAT** filled in by the Windows loader at startup. A `.dll` **exports** functions by name (or by ordinal number) in its **EAT** (Export Address Table). Tools like `dumpbin /imports` list what DLLs and functions a binary needs; `dumpbin /exports` lists what a DLL provides.
- **Example**: Our `genesis.exe` import verification checks `dumpbin /imports` to prove it imports **only `KERNEL32.dll`** and zero `MSVCRT.dll`/`api-ms-win-crt-*` functions (`NATIVE_DEPENDENCY_VERIFIED=1`).

### IAT (Import Address Table)
- **Aliases**: import address table, import thunk table, thunk array
- **Casual**: Sounds like a table you put food on.
- **Programming**: Runtime array of function pointers inside a PE module, filled by the Windows loader with actual addresses of imported DLL functions.
- **RE**: Calling `CreateFileW` from C code compiles into `call QWORD PTR [rip + IAT_slot]` (an **indirect call** through the IAT). Reverse engineers and hotpatchers love IAT entries because overwriting one pointer in the IAT redirects **every** call in that module to a hooked function without modifying `.text` code bytes!
- **Example**: An IAT hook replacing a pointer to `ReadFile` can log or modify reads performed by the IDE.

### Ordinal vs Name (PE exports)
- **Aliases**: export ordinal, ordinal-only export, export by name
- **Casual**: Ordinal numbers are 1st, 2nd, 3rd; names are labels like "Alice".
- **Programming**: Windows DLL exports can be looked up either by string name (`GetProcAddress(h, "CreateFileW")`) or by integer ordinal (`GetProcAddress(h, (LPCSTR)123)`).
- **RE**: Ordinal-only exports have no readable name in the DLL's export table — reverse engineers only see `#123` unless they have PDB symbol files or external documentation.
- **Example**: `GetProcAddress` takes `LPCSTR`; passing a tiny integer like `(LPCSTR)5` instead of a pointer to a string asks for export ordinal 5. If you accidentally pass `0` (`NULL`), that's a crash/failure!

### API Set (api-ms-win-*.dll)
- **Aliases**: API set contract, virtual DLL, api-ms-win-core-*
- **Casual**: Sounds like an elite group ("a set of APIs").
- **Programming**: Windows "virtual" DLL names in import tables (like `api-ms-win-core-file-l1-1-0.dll`) that are not real files on disk — they are contract aliases resolved at runtime by the loader to the real DLL (often `kernelbase.dll` or `kernel32.dll`).
- **RE**: If you inspect a normal MSVC-compiled program, you will see many `api-ms-win-crt-*.dll` imports (the **UCRT** — Universal C Runtime). Their presence proves the binary links against the Microsoft CRT, which is why our zero-CRT Genesis check explicitly rejects them and only allows `KERNEL32.dll`.

### CRT (C Runtime)
- **Aliases**: MSVC CRT, UCRT, libc, MSVCRT.dll, ucrtbase.dll, LIBCMT, MSVCRT
- **Casual**: Cathode Ray Tube (old big heavy TV/computer monitors!).
- **Programming**: The standard C library implementation providing `malloc`, `printf`, `strlen`, `memcpy`, file `fopen`, startup code, and exception runtime support. On MSVC it comes in **static** forms (`libcmt.lib` for `/MT`, `libcmtd.lib` for `/MTd`) or **dynamic** import forms (`msvcrt.lib`/`ucrt.lib` for `/MD`).
- **RE**: Linking with CRT pulls in large initialization code and imports `api-ms-win-crt-*` DLLs. Zero-CRT ("no CRT" or `/NODEFAULTLIB`) avoids all of that by linking only `kernel32.lib` and using OS primitives (`VirtualAlloc`, `ReadFile`, `WriteFile`) directly.
- **Example**: CRT literally means two different things depending on whether someone says "CRT monitor" (1970s glass TV tube) or "CRT imports" (C runtime library).

### Zero-CRT / Freestanding
- **Aliases**: `/NODEFAULTLIB`, freestanding, no-CRT, zero-CRT native core
- **Casual**: "Zero calories" or "freestanding house" (not attached to another building).
- **Programming**: Building native code without linking the C standard library runtime. Every memory, string, and formatting helper (`gv_alloc`, `gv_copy`, `gv_len`) must be provided by your own code or compiler intrinsics, and floating-point conversion/CRT startup do not exist automatically.
- **Example**: `FG056 — Zero-CRT native core builds` and our `genesis.exe` build (`/NODEFAULTLIB` + `kernel32.lib` only). This is why engine files cannot call `wcscmp`, `strlen`, or `printf` — they would cause `LNK2019` unresolved externals at link time!

### Import Library (.lib) vs Static Library (.lib)
- **Aliases**: `.lib` file, import lib, static lib
- **Casual**: Library = a building full of books.
- **Programming**: **Both** static libraries and import libraries use the `.lib` extension! A **static library** (like `rawrxd_genesis_v3.lib`) contains actual compiled machine code (`.obj` members) that gets copied into your `.exe`. An **import library** (like `kernel32.lib` or `user32.lib`) contains **no real function code** — only stubs and a table telling the linker "this symbol lives in `kernel32.dll` at runtime; fill in an IAT entry."
- **RE / Build trap**: In our session, `F:\rawrxd\kernel32.lib` was a tiny 1,548-byte hand-crafted import library used for zero-CRT builds. Because Windows `link.exe` searches the current working directory *before* `LIB` environment paths, running a test link from `F:\rawrxd` accidentally linked against that tiny stub instead of the full Windows SDK `kernel32.lib` — causing 175 "unresolved `__imp_`" errors! Changing directory or using the real SDK path fixed it instantly.

### `.dll` (Dynamic-Link Library)
- **Aliases**: DLL, shared library, dynamic link library
- **Casual**: Pronounced "dill" — sounds like pickle.
- **Programming**: A PE binary loaded into a process's address space at runtime (`LoadLibraryW`), sharing code among many programs without each `.exe` carrying a copy.
- **Example**: `rawrxd_genesis_v3_api.dll` is the DLL tested by `tests/genesis_v3_test.py` (`genesis_v3_expr`, `genesis_v3_ramf` tests). If a DLL is missing when an `.exe` starts, Windows pops "The code execution cannot proceed because X.dll was not found" (or exits with `0xC0000135` STATUS_DLL_NOT_FOUND — **that's the Windows equivalent of the Linux `ldd` missing shared library failure!**).

### Export Forwarder (Forwarder RVA)
- **Aliases**: forwarded export, forwarded export string
- **Casual**: A package forwarder mails boxes on to another address.
- **Programming**: In a DLL's export table, an export can point to a string like `"NTDLL.RtlAllocateHeap"` instead of code — telling the loader to redirect callers to a function in a different DLL (`ntdll.dll`).
- **RE**: When inspecting exports of `kernel32.dll` with `dumpbin /exports`, many entries forward to `KernelBase` or `ntdll` — following the forwarder is how you find the actual implementing code.

### Base Address / Image Base / HMODULE
- **Aliases**: load address, module base, base addr, HINSTANCE
- **Casual**: Base = bottom foundation of a building or a military base camp.
- **Programming**: Memory address where a DLL or EXE image starts in a process's virtual address space. For DLLs, `HMODULE` and `HINSTANCE` are literally this base address (`GetModuleHandleW(L"kernel32.dll")`).
- **RE**: In modern Windows with **ASLR**, the base address is randomized per process — e.g. `0x00007FF612340000` in one run and `0x00007FF63A120000` in another. Therefore debuggers print addresses in two ways: absolute VA (`0x00007FF612340FA0`) or module-relative (`genesis.exe+0x4FA0` or RVA `0x4FA0`).
- **Example**: Earlier in `genesis.exe` stdout you saw `MODULE_BASE_HI=32759 MODULE_BASE_LO=...` — Genesis splits its 64-bit module base into two 32-bit halves to print without CRT `printf`! Combine `(hi << 32) | lo` to get the full 64-bit base address.

### RVA (Relative Virtual Address) vs File Offset
- **Aliases**: RVA, relative virtual address
- **Casual**: RVA sounds like a recreational vehicle (`RV`).
- **Programming**: An address expressed as **offset from the module's image base** when loaded in memory (`VA = ImageBase + RVA`). This is the standard way PE headers describe where things are.
- **RE**: **RVA is not the same as file offset on disk!** Disk sections are aligned to `FileAlignment` (often `0x200` = 512 bytes), while in-memory sections are aligned to `SectionAlignment` (typically `0x1000` = 4 KB). A section starting at file offset `0x600` might be mapped at RVA `0x1000`. If you patch the `.exe` file on disk using an RVA as a file offset, you corrupt the wrong bytes!
- **Example**: To patch a byte in a loaded process at `genesis.exe+0x1234`, the runtime address is `base + 0x1234`. To patch the same byte in the `.exe` file on disk, you must convert RVA → raw file offset via the section header (`PointerToRawData`).

### Relocation (.reloc) & ASLR
- **Aliases**: base relocation, .reloc table, ASLR
- **Casual**: Relocation = moving to a new house or office. ASLR sounds like "ass-slur" if misheard — it is a security term!
- **Programming**: **ASLR** (Address Space Layout Randomization) loads EXEs/DLLs at random base addresses each boot/run to make hardcoded addresses unreliable for attackers.
- **RE**: When an EXE/DLL cannot load at its preferred `ImageBase`, the Windows loader uses the `.reloc` table to adjust every absolute address embedded in instructions and data by the delta (`actual_base - preferred_base`). Position-independent addressing (`lea rax, [rip + label]`) needs no relocation!
- **Example**: RIP-relative instructions (`mov eax, [rip+...]`) are why modern x64 code is naturally position-independent and easy to load at any base.

### Call Stack & Return Address
- **Aliases**: stack frame, return address, caller/callee
- **Casual**: Calling someone on the phone and calling back later.
- **Programming**: When function `A` calls function `B` with `CALL B`, the CPU pushes the address of the instruction *after* the `CALL` (the **return address**) onto the stack pointed to by `RSP`, and jumps to `B`. When `B` executes `RET`, the CPU pops that return address into `RIP` and resumes `A`.
- **RE**: Because `RSP` moves down as functions call deeper (stacks grow toward lower addresses on x86/x64), you can walk backwards from the current `RSP` reading return addresses — that is how a **call stack** view reconstructs the chain of callers in a debugger!

### Caller vs Callee
- **Aliases**: caller function, callee function
- **Casual**: Caller = person making a phone call; callee = person receiving it (like employee/employer).
- **Programming**: Caller = function doing the calling; callee = function being called. Calling conventions specify whether the **caller** or the **callee** is responsible for cleaning up arguments on the stack and saving certain registers.
- **Example**: In the Microsoft x64 calling convention, the **caller** always allocates 32 bytes of **shadow space** on the stack before `CALL`, so stack cleanup (`add rsp, ...`) is always done by the caller.

### x64 Calling Convention (Windows / MSVC)
- **Aliases**: Microsoft x64 ABI, `__fastcall`, Win64 ABI, 32-byte shadow space, home space
- **Casual**: A "convention" is a large meeting of fans or professionals (like Comic-Con!).
- **Programming**: The rules for how compiled x64 Windows functions pass arguments, return values, and preserve registers. First four integer/pointer arguments go in `RCX`, `RDX`, `R8`, `R9` (fifth+ on the stack). Floating-point first four go in `XMM0`–`XMM3`. Return value goes in `RAX` (or `XMM0` for floats). Volatile (caller-saved) registers: `RAX, RCX, RDX, R8, R9, R10, R11, XMM0–XMM5`. Nonvolatile (callee-saved) registers — **must be restored before `RET`** if a function modifies them: `RBX, RBP, RDI, RSI, R12, R13, R14, R15, XMM6–XMM15`.
- **RE**: If hand-written `.asm` code (like `genesis_main.asm`) modifies `RBX` or `R12` without saving/restoring it (`push rbx` ... `pop rbx`), the C/C++ caller that called it will crash mysteriously later because its saved variable in `RBX` got clobbered!
- **Example**: Shadow space (home space): before executing `CALL`, `RSP` must be 16-byte aligned *after* the return address push, and the caller must reserve 32 bytes (`sub rsp, 40` = 32 shadow + 8 alignment → after call return push = 16-aligned) so the callee can spill `RCX, RDX, R8, R9` if needed. Missing shadow space causes crashes in Windows API calls that use SSE (`movaps`) instructions on stack memory!

### Register Names & 32-bit Zero-Extension
- **Aliases**: RAX/EAX/AX/AL/AH, RCX/ECX/CX/CL/CH, RDX/EDX/DX/DL/DH
- **Casual**: Register = signing in at a hotel front desk, or the sound of a cash register.
- **Programming**: CPU registers are named overlapped views of the same hardware storage:
  - `RAX` = all 64 bits
  - `EAX` = bottom 32 bits (**writing to `EAX` automatically sets the top 32 bits of `RAX` to zero!**)
  - `AX` = bottom 16 bits (writing `AX` leaves the top 48 bits untouched!)
  - `AL` = bottom 8 bits, `AH` = bits 8–15.
- **RE**: `eax == 1` is the standard way to return a boolean `1` from a C function on x64 (`TRUE`). `xor eax, eax` is the 2-byte assembly idiom for setting `EAX = 0` (and therefore `RAX = 0`) — you will see `xor eax, eax` everywhere in disassembly instead of `mov eax, 0` because it is shorter and faster!
- **Example**: In `genesis_main.asm`, we wrote `xor r12d, r12d` to set `R12 = 0` cleanly without sign-extending garbage from the upper 32 bits.

### Flags Register (RFLAGS) & Jcc
- **Aliases**: RFLAGS, EFLAGS, CF, ZF, SF, OF, DF, carry flag, zero flag, sign flag, overflow flag
- **Casual**: Flags are cloth banners on poles.
- **Programming**: Special bits in `RFLAGS` reflecting results of arithmetic/comparison instructions: `CF` (unsigned carry/borrow, bit 0), `PF` (parity), `ZF` (result == 0, bit 6), `SF` (sign bit set / negative, bit 7), `OF` (signed overflow, bit 11), `DF` (direction for string instructions `rep movsb` — forward when 0, backward when 1!), `TF` (Trap Flag, bit 8 — used by debuggers for single-stepping!).
- **RE**: `CMP a, b` is internally just a subtraction `a - b` whose result is thrown away, keeping only the flags! `JE` / `JZ` jumps if `ZF=1`; `JB` (below, unsigned) jumps if `CF=1`; `JL` (less, signed) jumps if `SF != OF`; `JA` jumps if `CF=0 and ZF=0`. Reverse engineers reconstruct `if` statements from these `Jcc` branches.
- **Example**: Signed vs unsigned jump confusion is a classic C bug turned assembly mystery: `-1` compared with unsigned `<` behaves as a giant positive number (`0xFFFFFFFFFFFFFFFF`), so `JL` jumps while `JB` does not!

### NOP, Sled, and Padding
- **Aliases**: NOP (`0x90`), NOP sled, NOP padding
- **Casual**: "No-op" in casual conversation just means "nothing happened."
- **Programming**: Assembly instruction that does nothing except advance `RIP` by 1 byte (`0x90` on x86-64).
- **RE**: **NOP sled**: a long run of `0x90` bytes placed before shellcode so an attacker jumping approximately into the sled slides harmlessly down to the real payload. In hotpatching, padding or reserved `NOP` sleds before a function prologue give space for a 5-byte `JMP` trampoline patch!

### Prologue, Epilogue, Leaf Function
- **Aliases**: function prologue, epilogue, leaf function, stack frame setup
- **Casual**: Prologue = the introductory chapter at the start of a novel; Epilogue = the closing section at the end!
- **Programming**: Function prologue = instructions at start of a function saving registers/setting up stack (`push rbp; mov rbp, rsp; sub rsp, 32`). Epilogue = instructions at the end undoing it (`add rsp, 32; pop rbp; ret`).
- **RE**: A **leaf function** calls no other functions (contains no `CALL` that reaches other code). Leaf functions often skip stack setup entirely and do not need to allocate shadow space — which makes them easier to hand-write in MASM and simpler to disassemble.

### Thunk & Trampoline
- **Aliases**: import thunk, jump thunk, trampoline stub
- **Casual**: "Thunk" sounds like the sound of a dull heavy hit ("thunk!"); a trampoline is gym equipment you bounce on.
- **Programming**: A **thunk** is a tiny piece of code that just jumps to another function (often to convert an indirect call into a direct jump, or forward an API call). A **trampoline** is a small stub placed in a patched location that runs original overwritten instructions and jumps back to the original code after the hook finishes.
- **RE**: Detour/hook trampolines let a hotpatch run its custom logic *and* still execute the original function body.

### Hook, Detour, Hotpatch vs Weight Hotpatch
- **Aliases**: API hook, inline hook, detour, hotpatch, live hotpatching
- **Casual**: Hook = a curved piece of metal for hanging coats; Patch = a piece of cloth sewn over a hole in jeans!
- **Programming**: Intercepting or modifying software behavior at runtime without recompiling/restarting the whole program. In RawrXD there are two very different things called "hotpatching":
  1. **Code/memory/binary hotpatching** (`model_memory_hotpatch`, `byte_level_hotpatcher`, `unified_hotpatch_manager`): modifying bytes in RAM or files, hooking calls, patching tensors in memory.
  2. **GGUF model tensor hotpatching**: modifying actual model weight values or runtime parameter values (like temperature) in a loaded model.
- **RE**: Patching 5 bytes in a function's first instruction with `E9 <rel32>` (x86-64 unconditional near `JMP` relative 32-bit offset) redirects execution — but relative jumps only reach ±2 GB from the current instruction! Jumping further needs a 14-byte absolute jump stub (`FF 25 ...` or `mov rax, addr; jmp rax`).

### Byte Order (Endianness — Little-Endian)
- **Aliases**: little-endian, big-endian, endianness
- **Casual**: Endian comes from Jonathan Swift's *Gulliver's Travels* (Lilliputians who crack boiled eggs at the little end!).
- **Programming**: Order in which bytes of a multi-byte number are stored in memory. **x86/x64 is little-endian**: the least-significant byte is stored first.
- **RE**: If you read 4 bytes `78 56 34 12` in a hex dump of a Windows binary, the 32-bit integer value is `0x12345678` — **you read hex bytes backwards in pairs**! This trips up everyone learning RE.
- **Example**: String `MAGIC` for RAMF is `0x31544C4156464D52`. In memory/file, its bytes are `52 4D 56 4C 54 31`? Wait — compute: low byte is `0x52` (`'R'`), then `0x4D` (`'M'`), then `0x56` (`'V'`), `0x4C` (`'L'`), `0x54` (`'T'`), `0x31` (`'1'`) → bytes `R M V L T 1` = `"RMVLT1"`. That matches ASCII `"RAMF"`? Actually `"RAMF1LTRM"` — check `bytes.fromhex('524d564c5431')` = `b'RMVLT1'`. Decoding magic strings requires little-endian byte order!

### Pointer Dereference & `lea` vs `mov`
- **Aliases**: dereference, `lea` (load effective address)
- **Casual**: Referencing = mentioning someone in conversation ("referencing a source").
- **Programming**: Dereferencing a pointer `*p` means going to the memory address stored in `p` and reading/writing the data there.
- **RE**: `mov rax, [rbx]` reads 8 bytes **from memory at address stored in `RBX`** (dereference). `lea rax, [rbx]` ("load effective address") simply computes `RBX` itself (the address!) and puts it into `RAX` — it does **not** read memory! Programmers and REs constantly use `lea` just as a fast arithmetic instruction (`lea eax, [rcx + rcx*4]` computes `5 * ECX` in one instruction).
- **Example**: `[rcx]` in Intel syntax square brackets always means "memory at this address" — brackets = dereference.

### Alignment & `#pragma pack`
- **Aliases**: alignment, struct alignment, padding, `#pragma pack(push, 4)`
- **Casual**: Aligning = lining things up neatly in a row.
- **Programming**: CPUs prefer multi-byte values at addresses divisible by their size (8-byte pointer at multiple of 8). Compilers insert invisible **padding** bytes between struct fields to keep them aligned. `#pragma pack(push, 4)` tells MSVC to use a **maximum 4-byte alignment** for struct fields so structs pack tighter (no 8-byte gaps).
- **RE**: **Packing (`#pragma pack`) is not ZIP compression!** It changes binary byte offsets of struct fields — which is why `gv3.h` uses `#pragma pack(push, 4)` on `GvSkill` and `GvCall` and asserts `sizeof(GvSkill) == 128` and `sizeof(GvCall) == 104` with `typedef char gv_chk1[...]` compile-time checks! Changing packing breaks file layouts or cross-language ABI compatibility.

### String Conventions (`char*` NUL-terminated vs `wchar_t*` UTF-16 vs length-prefixed)
- **Aliases**: C string, wide string, LPSTR, LPCSTR, LPWSTR, LPTSTR, BSTR, Pascal string
- **Casual**: A piece of string or twine used to tie things up.
- **Programming**: C strings end with an invisible zero byte `'\0'` (`0x00`) — so `"abc"` occupies **4 bytes** in memory (`61 62 63 00`). A string containing an embedded NUL stops early when passed to `strlen`. Length-prefixed strings store an explicit integer length instead of a terminator.
- **RE**: Windows has **two parallel API worlds**: suffix `A` (ANSI — `CreateFileA` takes 8-bit `char*` strings) and suffix `W` ("Wide" — `CreateFileW` takes 16-bit `wchar_t*` strings, 2 bytes per character on Windows!). `T` macros (`TCHAR`, `LPTSTR`) resolve to `A` or `W` depending on `UNICODE` define. Calling `CreateFileA` with a `wchar_t*` gives `"C"` (stops at the second byte `0x00`!). Passing an even-length narrow buffer to `strlen` vs `wcslen` mismatches sizes.
- **Example**: In `ramf_fg_tests.cpp` our `RAMF_Open` expects `const wchar_t*` (`CreateFileW` style) while `RAMF_Write` keys are `const char*` narrow strings.

### Disassembler vs Decompiler vs Compiler
- **Aliases**: disasm, decomp, compiler
- **Casual**: Disassemble = taking a machine apart with a wrench; Decompile = reverse of compiling.
- **Programming**: **Compiler** (`cl.exe`, `ml64`): source code → machine code. **Disassembler**: machine code bytes → assembly text instructions (`mov rax, rbx`). **Decompiler**: machine code bytes → approximate high-level C-like pseudo-code (`if (v1 > 0) { ... }`).
- **RE**: Decompilation is **lossy** — variable names, comments, macro names, and exact types were destroyed during compilation and can only be guessed. Never treat decompiled pseudo-code as exact source code!

### Symbol & Symbol Table (PDB / DWARF)
- **Aliases**: symbol, PDB, debug symbols, stripped binary, mangled name
- **Casual**: A symbol is a shape representing an idea (like a heart symbol for love, `$` for dollars).
- **Programming**: In linking/debugging, a **symbol** is a named address — a function name or global variable name mapped to a location.
- **RE**: Without symbols (a **stripped** binary with no PDB), reverse engineers see `sub_1400123A0` or `qword_140045008` instead of `calculateChecksum` or `g_contextCount`. With a `.pdb` (Program Database file from MSVC), a debugger resolves names, source file names, line numbers, parameter types, and local variable layouts!
- **Example**: Our native debugger report shows `"Function: crash, Source: source_debuggee.cpp:42"` and variable names like `g_total` and `pt.y` — that rich display comes from debug symbol information (PDB/CodeView/DbgHelp), not magic.

### Name Mangling (`?RAMF_Close@@...`) & `extern "C"`
- **Aliases**: C++ name mangling, decorated name, C linkage, `extern "C"`
- **Casual**: Mangled = badly crushed or damaged.
- **Programming**: C++ supports function overloading (two functions with the same name but different parameter lists). Linkers need unique names for each overload, so MSVC encodes parameter types into a long symbol like `?RAMF_Close@@YAXPEAURamfStore@@@Z` (C++ linkage). C has no overloading and uses plain `RAMF_Close` (**C linkage**).
- **RE / Build trap**: If you compile a C file with `cl` (`.c` compiles as C) exporting `RAMF_Close`, and `#include "gv3.h"` from a `.cpp` test file *without* `extern "C"` around `#include "gv3.h"`, the C++ compiler expects `_Z` / `?...@@` mangled names and fails to link with **`LNK2019` unresolved external symbol `?RAMF_Close@@...` — Hint on symbols that are defined and could potentially match: `RAMF_Close`**! That exact hint message in `link.exe` is the telltale signature of a missing `extern "C"`.

### Hotpatch vs Cold Patch vs Recompile
- **Aliases**: hotpatching, live patching, cold patching
- **Casual**: Hot = high temperature; cold = low temperature.
- **Programming**: **Hotpatch** = modifying code/data of a **currently running** process in memory (no restart). **Cold patch** = modifying the `.exe`/`.dll` file on disk while the program is not running (takes effect next launch). **Recompile** = changing source code and rebuilding a new binary.
- **Example**: RawrXD's three-layer hotpatching system operates live (memory layer, byte level, server layer). Note that hotpatching a file on disk while a program is running on Windows usually fails because Windows locks running `.exe` files against write access (`ERROR_SHARING_VIOLATION`)!

### Pattern Scanning & Signatures (Boyer-Moore, Wildcards)
- **Aliases**: signature scan, byte pattern, AOB (array of bytes), Boyer-Moore
- **Casual**: Signature = your handwritten name on a check.
- **Programming**: Searching memory or a file for a sequence of bytes (e.g. `48 89 5C 24 ?? 57 48 83 EC 20`), where `??` is a **wildcard** byte that matches anything (used for addresses/immediates that change with ASLR).
- **RE**: Byte signatures find functions by their distinctive instruction bytes instead of symbol names (which stripped binaries lack). **Boyer-Moore** is a famous fast string/pattern searching algorithm that skips ahead up to `pattern_length` bytes per mismatch instead of checking every byte one by one.
- **Example**: `byte_level_hotpatcher` uses Boyer-Moore pattern matching to locate GGUF tensors in binary data without reparsing the whole model.

### Stub (in binaries and tests)
- **Aliases**: stub, stubbed function, placeholder stub
- **Casual**: A stub is the small leftover end of a pencil or a torn movie ticket stub.
- **Programming**: A minimal placeholder function that has the right function signature but does little or no real work (sometimes just `return 0;` or `return true;`, or throws "not implemented").
- **RE**: Two different uses:
  1. **Import stub / jump stub** — tiny trampoline code calling a DLL function (useful, legitimate!).
  2. **Placeholder stub in source code** — unfinished implementation pretending to be a feature. Audits grep for stubs or test for them because a UI button that calls `return true;` compiles and "passes" link, but fails **runtime functional verification**!
- **Example**: Gate rules state `SOURCE_WIRED != RUNTIME_REACHED` precisely because a stub is wired into a menu handler and compiles cleanly, yet does nothing real.

### Pack (executable packing) vs Pack (`#pragma pack`)
- **Aliases**: packed executable, crypter, packer
- **Casual**: Packing a suitcase for a trip.
- **Programming**: Executable packing compresses/encrypts a `.exe`'s sections and prepends a small unpacker stub so at runtime the original code is decrypted/uncompressed in memory and jumped to. Used legitimately for compression (UPX) and maliciously to hide malware strings from antivirus signature scans.
- **Example**: If a `.exe` has huge entropy in `.text` and only a few readable strings, REs suspect it is packed (like UPX) and unpack it in memory first. Contrast with `#pragma pack(4)` in `gv3.h`, which has nothing to do with compression — it only controls struct byte alignment!
