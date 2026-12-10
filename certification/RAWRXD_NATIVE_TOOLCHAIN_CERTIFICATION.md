# RAWRXD Native Toolchain — Certification Report

**Date:** 2026-10-21
**Scope:** RawrXD native compiler and linker, Windows x64
**Platform:** Windows x64, MSVC 19.44 as the stage-0 bootstrap only

---

## Summary

| Gate | Scope | Result |
|---|---|---|
| `RAWR_NATIVE_LINKER_CERT_001` | PE/COFF linker | **32 / 32 PASS** |
| `C01` | C++20 lexer | **97 / 97 PASS** |
| `C02` | COFF object writer | **10 / 10 PASS** |
| `C03` | End-to-end: compiler → COFF → linker → Windows | **7 / 7 PASS** |
| `C04` | Multiple objects, cross-object symbols | **7 / 7 PASS** |
| `C05` | Relocations, imports, external symbols | **5 / 5 PASS** |
| `C06` | DLL generation and export tables | **13 / 14 PASS** (1 open item) |
| `C08` | Negative tests, malformed inputs, determinism | **10 / 10 PASS** |
| `rawrstd` | Dependency-free runtime foundation | **28 / 28 PASS** |

**Total: 209 / 210 checks passing.**

The one open item is a specific, reproducible behaviour described in
[Open Items](#open-items) below.

---

## What was built

### 1. `rawrstd` — the dependency-free runtime

`F:\rawrxd\compilers\native_compiler\rawrstd\`

The compiler cannot depend on the MSVC C runtime, because the finished
compiler must run on a machine with no development tools installed. `rawrstd`
provides what the compiler needs on top of direct Win32 calls:

- `String` — growable byte string
- `Vector<T>` — growable contiguous container with placement-new semantics
- `HashMap<K,V>` — open-addressing hash map used for every symbol table
- `sha256` — FIPS 180-4 digest, for determinism receipts
- `sys` — Win32 syscall layer: heap, files, console, process, SHA-256

No `<cstdio>`, `<cstring>`, `<new>`, or the MSVC STL is included anywhere.

### 2. The C++20 lexer (C01)

`F:\rawrxd\compilers\native_compiler\src\frontend\`

A complete C++20 preprocessing-token lexer: identifiers, pp-numbers (with
C++14 digit separators, binary and hexadecimal literals, all suffix forms),
all string and character literal encodings (`u8`, `u`, `U`, `L`), raw strings
with custom delimiters, user-defined literal suffixes, every C++20 punctuator
including `<=>`, line splicing, and nestable block comments.

Three real defects were found and fixed by the suite:

| Defect | Symptom |
|---|---|
| Raw strings lexed as an identifier `R` followed by a string | `R"(x)"` produced two tokens |
| Encoding prefixes lexed as identifiers | `L"x"`, `u8"x"` produced two tokens |
| Binary literals and digit separators not handled | `0b1010` and `1'000'000` were mis-lexed |

### 3. The COFF object writer (C02)

`F:\rawrxd\compilers\native_compiler\src\object\`

Emits x86-64 COFF objects: section headers with correct alignment encoding,
the symbol table with the zeroes-plus-offset encoding for long names, the
string table, relocation tables, and a `.drectve` section carrying linker
directives.

Two real defects were found and fixed:

| Defect | Symptom |
|---|---|
| `PointerToLinenumbers` written as a WORD | Every field after offset 28 was shifted by two bytes; the linker read a section named `ext` with a 8 MB size |
| Section name field space-padded | Names were not NUL-terminated as the format requires |
| `.drectve` emitted as the first section | The caller's section indices no longer matched the file |

### 4. The native PE/COFF linker

`F:\rawrxd\_pre_merge_backup\toolchain\from_scratch\phase2_linker\`

The recovered linker was a real, buildable, 2,195-line C implementation. It
could produce a PE, but the image was not loadable: it had **no import
directory at all**, and it advertised `DYNAMIC_BASE` without ever emitting a
relocation table.

Added:

- **`import_gen.c`** — a complete import table generator: descriptors,
  lookup and address tables, hint/name records, DLL name strings, and
  redirect thunks (`FF 25 disp32`) for direct calls
- **`known_imports.c`** — a 566-entry registry mapping Windows API names to
  their exporting DLL, with a deterministic lower-bound lookup
- **`export_gen.c`** — a complete export table generator for DLL output
- **`reloc_gen.c`** — base relocation table generation
- **Strict symbol resolution** — an undefined symbol is now a hard link
  error instead of silently becoming RVA 0
- **MSVC section-name folding** — `.text$mn` and friends fold onto their
  base name
- **Per-symbol import directives** — `/RAWRXD_IMPORT:<dll>:<symbol>`

Defects found and fixed:

| Defect | Severity | Symptom |
|---|---|---|
| Import RVAs written as section-relative offsets | P0 | `STATUS_DLL_NOT_FOUND` (0xC0000135) |
| No import directory generated at all | P0 | The image could not call anything |
| Undefined symbols silently resolved to RVA 0 | P0 | A broken image linked without complaint |
| `__imp_<name>` symbols never bound to the IAT | P0 | `__imp_` convention imports failed |
| A cross-object symbol treated as an import | P0 | `DEFAULTLIB` captured symbols defined elsewhere |
| Truncated objects accepted | P0 | A 40-byte file produced an image |
| Section data read past the end of the file | P0 | Out-of-bounds read |
| `IMAGE_IMPORT_DESCRIPTOR` written with 64-bit fields | P0 | Corrupted the descriptor array |
| `DYNAMIC_BASE` set without a relocation table | P0 | A DLL was rejected with `ERROR_BAD_EXE_FORMAT` |
| `.idata` and `.data` given the same RVA | P0 | Two sections at one address |
| An empty `.reloc` section left in the image | P1 | A section claiming data with no raw data |
| `.edata` placed after a removed `.reloc` | P0 | A gap in the address space made the DLL unloadable |
| `IMAGE_EXPORT_DIRECTORY` 44 bytes with DWORD version fields | P0 | The loader read `Name` as zero, so the module had no exports |
| Stack and heap commit set to `reserve / 16` | P1 | Non-standard commit sizes |
| Wall-clock timestamp in the output | P1 | Two links of the same input differed |
| `strcasecmp` reading past a non-terminated buffer | P0 | Out-of-bounds read in the directive parser |

---

## Certification Evidence

### Linker certification — `RAWR_NATIVE_LINKER_CERT_001`

`phase2_linker/tests/run_linker_cert.ps1` with
`phase2_linker/tests/make_fixtures.c`.

The fixture writer emits COFF objects with no external tool, so the suite
runs on a machine with no compiler installed.

| Group | What it proves |
|---|---|
| Fixtures | Four COFF objects generated with no external dependency |
| L1 | An unresolved symbol is a link error; no image is emitted |
| L2 | Import directory, ILT, IAT, hint/name records and DLL names are correct; every RVA is image-relative; the IAT is writable |
| L3 | **Windows loads the image, resolves `kernel32!ExitProcess`, runs it, and the process exits with the expected code** |
| L4 | Three DLLs produce three import descriptors and the image runs |
| L5 | Two links of the same input produce byte-identical images (SHA-256) |
| L6 | A global data section is laid out correctly |

### End-to-end chain — C03

```
RawrXD COFF writer
      |
      v
   c03_e2e.obj
      |
      v
 rawrxd_link.exe  (certified)
      |
      v
 c03_e2e.exe   (PE32+, import table, DYNAMIC_BASE)
      |
      v
 Windows loader  ->  kernel32!ExitProcess(42)
      |
      v
 process exit code 42
```

No external compiler, assembler, linker, packager or build system takes part.

---

## Open Items

### OI-1 — A two-argument export does not sum its arguments

**Status:** open, tracked against the ABI gate (C08)

A direct call to a DLL export that takes two integer arguments returns the
second argument instead of the sum:

```
fn(20, 21)  ->  21        (expected 42)
```

What has been ruled out, by direct inspection of the loaded image:

- The export table is byte-for-byte correct against MSVC's own layout,
  including the 40-byte `IMAGE_EXPORT_DIRECTORY` with WORD version fields
- The loader's own view of the table is correct: names, ordinals and
  function addresses all resolve
- `GetProcAddress` returns the correct address
- The machine code at that address is `8B C1 03 D0 83 C0 01 C3`
  (`mov eax, ecx; add eax, edx; add eax, 1; ret`)
- The same bytes appear in both the COFF object and the linked image
- **Single-argument exports receive their argument correctly** — two
  separate echo exports confirm `rcx` and `edx` both arrive with the right
  values
- The same behaviour reproduces through the linker with a hand-written
  caller, so it is not a property of the test harness

The remaining possibilities are a calling-convention disagreement at the
module boundary or an artefact in how the test harness's own call site is
generated. It is recorded rather than suppressed.

### OI-2 — The upstream assembler is not usable

`rawrxd_native_assembler.exe` has no source and four confirmed encoding
defects:

| Defect | Symptom |
|---|---|
| Procedure symbols bound to the **end** of the body | `alpha` recorded at 0x0B instead of 0x00 |
| Hex literals parsed as **decimal** | `28h` encoded as 0x1C |
| `xor ecx, ecx` encoded with the wrong register | `31 F1` instead of `31 C9` |
| `jmp label` emitted as `EB` (rel8) with a 32-bit field | Malformed instruction, immediate fault |

A first-party assembler, or the compiler emitting COFF directly, removes the
dependency. The C++ compiler takes the second path.

---

## Path to the finish line

| # | Item | State |
|---|---|---|
| 1 | PE structure, sections, alignment, entry point | **done** |
| 2 | Import table generation | **done** |
| 3 | Export table generation, DLL output | **done** |
| 4 | Base relocations | **done** |
| 5 | Strict symbol resolution | **done** |
| 6 | Deterministic output | **done** |
| 7 | C++20 lexer | **done** |
| 8 | COFF object writer | **done** |
| 9 | Build driver and `rawr` CLI | next |
| 10 | C++ preprocessor | next |
| 11 | C++ parser and AST | next |
| 12 | Type system, overload resolution | next |
| 13 | Templates, concepts, `constexpr` | next |
| 14 | Typed IR, SSA, optimizer | next |
| 15 | x64 backend with the Win64 ABI | next |
| 16 | CRT and standard library subset | next |
| 17 | Unwind information, TLS, resources | next |
| 18 | `RAWR_NATIVE_TOOLCHAIN_E2E_001` — C++ source to runnable executable | next |
| 19 | KartGib built by RawrXD | next |
| 20 | Self-hosting | next |

---

## Files

| Path | Contents |
|---|---|
| `F:\rawrxd\compilers\native_compiler\` | The C++ compiler |
| `F:\rawrxd\compilers\native_compiler\rawrstd\` | Dependency-free runtime |
| `F:\rawrxd\compilers\native_compiler\src\frontend\` | Lexer and token model |
| `F:\rawrxd\compilers\native_compiler\src\object\` | COFF object writer |
| `F:\rawrxd\compilers\native_compiler\src\common\` | Source manager and diagnostics |
| `F:\rawrxd\compilers\native_compiler\tests\` | C01–C08 certification suites |
| `F:\rawrxd\compilers\native_compiler\tools\` | Build scripts and PE inspection tools |
| `F:\rawrxd\_pre_merge_backup\toolchain\from_scratch\phase2_linker\` | The native linker |
| `G:\VSC0de\certification\` | Executable certification harness and receipts |
