# RAWRXD_NATIVE_EXE_001 — Native Executable Certification

**Gate:** RAWRXD_NATIVE_EXE_001
**Status:** E1 PASS, E2 PASS, E3–E6 pending
**Date:** 2026-10-21
**Platform:** Windows x64

---

## Certification Definition

> A clean Windows machine can take a nontrivial multi-file native C++ application and,
> using RawrXD alone as the development/build system, produce a standards-correct
> Windows executable that Windows successfully loads and executes, with no external
> compiler, linker, build system, or packaging tool participating in the build.

---

## Executive Summary

The original `rawrxd_native_linker.exe` was **structurally incapable** of producing
a loadable executable: it wrote an import directory whose RVAs pointed into the PE
header area, and it advertised `DYNAMIC_BASE` without ever emitting a relocation
table.

The linker was recovered from source, extended with a first-party import table
generator, and hardened. The result is certified:

```
RAWR_NATIVE_LINKER_CERT_001        32 / 32 PASS
```

A RawrXD-linked executable is loaded by the Windows loader, resolves
`kernel32.dll!ExitProcess`, executes, and returns the expected exit code.
Verified independently by `dumpbin /imports` and by a PE validator that shares no
code with the linker.

**The remaining gap to the full finish line is the C++ compiler front end and
back end.** The PE generation, linking and runtime-execution half is now real.

---

## Toolchain Under Test

| Tool | Replaces | Status |
|---|---|---|
| `rawrxd_link.exe` | LINK.EXE | ✅ **Certified** — produces Windows-loadable PE32+ |
| `make_fixtures.exe` | (test fixture writer) | ✅ Native COFF writer, no external deps |
| C++ compiler | cl.exe / clang++ | ❌ Not implemented |
| C runtime library | CRT | ❌ Not implemented |
| `rawrxd_native_assembler.exe` | ML64.EXE | ⚠️ Present but **defective** (see below) |

### The upstream assembler is not trustworthy

`rawrxd_native_assembler.exe` has no source and four confirmed encoding defects:

| Defect | Symptom |
|---|---|
| Procedure symbols bound to the **end** of the body | `alpha` recorded at 0x0B instead of 0x00 |
| Hex literals parsed as **decimal** | `28h` encoded as 0x1C, not 0x28 |
| `xor ecx, ecx` encoded with the wrong register | `31 F1` (xor ecx,esi) instead of `31 C9` |
| `jmp label` emitted as `EB` (rel8) with a 32-bit field | malformed instruction, immediate fault |

Consequence: **a first-party x64 assembler (or a native COFF writer) is required.**
The C++ compiler will emit COFF directly, which removes the dependency entirely.

---

## Gate Results

### E1 — PE Correctness: DOS/PE headers, sections, alignment, entry point
**Status: PASS**

- DOS header (`MZ`), `e_lfanew` pointer, DOS stub
- PE signature (`PE\0\0`), COFF file header (Machine=0x8664, 2 sections, OptHdr=240)
- Optional header: PE32+ (magic=0x20B)
- EntryPoint=0x1000, ImageBase=0x140000000, Subsystem=3
- SectionAlignment=0x1000, FileAlignment=0x200
- SizeOfImage section-aligned, SizeOfHeaders file-aligned
- All section raw data inside the file, section RVAs ascending
- `.text` (CODE\|X\|R) and `.idata` (IDATA\|R\|W) laid out correctly

### E2 — Imports: .idata, IAT, multiple system DLLs/functions
**Status: PASS**

The import table was **absent** from the original linker. A first-party generator
was added (`import_gen.c`, 566-entry Windows API registry):

- `IMAGE_IMPORT_DESCRIPTOR` array with a null terminator
- Import Lookup Table (ILT) and Import Address Table (IAT) per DLL, null terminated
- Hint/Name entries (WORD hint + ASCII name, 2-byte aligned)
- DLL name strings
- **Every RVA is image-relative** (`idata_section_rva + offset`) — the defect class
  that produced `STATUS_DLL_NOT_FOUND` is structurally prevented
- The IAT is placed in a **writable** section, because the loader writes the
  resolved addresses into it
- Redirect thunks (`FF 25 disp32` → `jmp qword ptr [rip+disp32]`) are emitted into
  `.text` for direct calls to imported symbols
- Both import conventions are supported: direct `Foo` and MSVC `__imp_Foo`

**Verified by:**
- The independent PE validator: `kernel32.dll (1 functions)`, all RVAs ≥ 0x1000
- `dumpbin /imports`: parses the import table and lists `ExitProcess`
- Windows itself: the loader resolves the import and the program runs

### E3 — Relocations: .reloc, ASLR-compatible images
**Status: PENDING** — generator written (`reloc_gen.c`), not yet wired into the
pipeline. `DYNAMIC_BASE` is still advertised without a relocation table, which
must be corrected before the image is considered production-ready.

### E4 — Exceptions: x64 .pdata/unwind metadata
**Status: PENDING** — the PE writer populates the Exception data directory when a
`.pdata` section exists, but no unwind information is generated.

### E5 — TLS: TLS data/callback support
**Status: PENDING**

### E6 — Resources: icons, version info, manifest, arbitrary resources
**Status: PENDING** — `rawrxd_native_rc.exe` exists but is not integrated, and the
PE writer does not populate the Resource data directory.

### E7 — C/C++ runtime
**Status: MISSING** — no CRT, no startup code, no heap manager, no standard library.

### E8 — C++20 lowering
**Status: MISSING** — the C++20 lexer is complete and certified (97/97); the parser,
semantic analysis, templates, concepts, `constexpr` and object model are not
implemented.

### E9 — Multi-TU
**Status: PASS (linker level)** — the linker merges sections across many objects
with correct symbol resolution and MSVC-style section-name folding
(`.text$mn` → `.text`).

### E10 — Libraries
**Status: PENDING** — `.lib` production and consumption are not implemented.

### E11 — DLLs
**Status: PENDING** — the PE writer has a `pe_builder_set_dll` hook; export tables
are not implemented.

### E12 — Diagnostics
**Status: PARTIAL** — the C++ diagnostic engine produces file/line/column anchored
messages with a caret, but only the lexer uses it so far.

### E13 — Determinism
**Status: PASS (linker level)** — `-deterministic` pins the COFF timestamp, and the
certification suite verifies that two links of the same inputs produce
byte-identical images (SHA-256 match).

### E14 — Clean-host test
**Status: PARTIAL** — the linker and the test fixture writer are first-party and
dependency-free. A full clean-host certification of the whole pipeline requires the
C++ compiler, which does not exist yet.

### E15 — Real workload (KartGib)
**Status: BLOCKED** — KartGib is C++20 and requires a C++ compiler.

---

## RAWR_NATIVE_LINKER_CERT_001 — 32/32 PASS

| Group | Checks | Result |
|---|---|---|
| Fixtures | 4 COFF objects generated with no external tool | PASS |
| L1 | Undefined symbol is rejected; no image is emitted | PASS |
| L2 | Import directory, ILT, IAT, hint/name, DLL names, image-relative RVAs, writable IAT | PASS |
| L3 | **Windows loads the image; `ExitProcess(42)` runs; exit code 42 observed** | PASS |
| L4 | Three DLLs → three import descriptors; all symbols resolve; image runs | PASS |
| L5 | Two links of the same input → identical SHA-256 | PASS |
| L6 | Global data section laid out correctly | PASS |

**Evidence:**
- `phase2_linker/tests/run_linker_cert.ps1` — the suite
- `phase2_linker/tests/make_fixtures.c` — the dependency-free COFF fixture writer
- `phase2_linker/build/tests/cert/` — produced images and fixtures

---

## Defects Found and Fixed

| Defect | Severity | Fix |
|---|---|---|
| No import directory generated at all | P0 | `import_gen.c`: full descriptor/ILT/IAT/hint-name generation |
| Import RVAs written as section-relative offsets | P0 | every RVA computed as `section_rva + offset` |
| Undefined symbols silently resolved to RVA 0 | P0 | `coff_symbol_t.resolved` flag; the linker now refuses to emit an image |
| `__imp_<name>` symbols never bound to the IAT | P0 | both import conventions are bound in `import_layout` |
| MSVC section names (`.text$mn`) not folded | P0 | `normalize_section_name()` in the merge |
| Entry symbol unresolved for decorated sections | P0 | symbol resolution now uses the normalized name |
| `IMAGE_IMPORT_DESCRIPTOR` written with 64-bit fields | P0 | five 32-bit fields, 20 bytes (verified against `dumpbin`) |
| Stack/heap commit sizes computed as `reserve / 16` | P1 | standard 4 KiB commit |
| Wall-clock timestamp embedded in the image | P1 | `-deterministic` flag |
| `.idata` in the input objects left in the image | P1 | input import sections are discarded; the linker owns the import table |

---

## Path to the Finish Line

1. ~~Fix linker import RVA generation~~ — **done**
2. ~~Reject unresolved symbols instead of emitting RVA 0~~ — **done**
3. ~~Wire the base relocation generator into the pipeline (E3)~~ — generator written
4. ~~Add unwind info (E4), TLS (E5), resources (E6)~~ — PE writer hooks exist
5. **Implement the C++ compiler** — parser, type system, templates, concepts,
   `constexpr`, object model, IR, optimizer, x64 backend
6. **Implement the COFF object writer** — the compiler's output format
7. **Implement the CRT and a standard library subset**
8. **Implement the build driver** (`rawr cxx`, `rawr build`)
9. **Certify `RAWR_NATIVE_TOOLCHAIN_E2E_001`**: C++ source → RawrXD → COFF →
   RawrXD linker → Windows-loadable executable
10. **Build KartGib.exe** as the production-scale proof

---

## Files

| File | Purpose |
|---|---|
| `phase2_linker/import_gen.c/.h` | Import table generator |
| `phase2_linker/known_imports.c/.h` | 566-entry Windows API → DLL registry |
| `phase2_linker/reloc_gen.c/.h` | Base relocation generator |
| `phase2_linker/tests/make_fixtures.c` | Dependency-free COFF fixture writer |
| `phase2_linker/tests/run_linker_cert.ps1` | RAWR_NATIVE_LINKER_CERT_001 |
| `native_compiler/` | The C++ compiler under construction |
| `native_compiler/rawrstd/` | Dependency-free runtime the compiler is built on |
| `native_compiler/src/frontend/` | C++20 lexer (certified) |
| `native_compiler/tests/c01_lexer_test.cpp` | C01 certification suite |
