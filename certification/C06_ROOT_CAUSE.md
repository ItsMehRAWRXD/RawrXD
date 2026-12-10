# C06 — Two-Argument DLL Export Defect: Root Cause

**Status:** RESOLVED
**Verdict:** the defect was in the certification fixture, not in the linker.

---

## Summary

A DLL export that takes two integer arguments returned the second argument
instead of the sum of both. The behaviour was traced to the exact byte in the
produced image, and the image turned out to be correct.

**The root cause was an incorrect x86-64 opcode in the test fixture.**

---

## The evidence

| Check | Result |
|---|---|
| The export directory, decoded field by field against the PE specification | Every name, ordinal, function RVA and table offset correct |
| The machine code at the resolved address, read from the mapped image | `8B C1 03 D0 83 C0 01 C3` |
| The compiler's call sequence, disassembled | `mov edx,15h; mov ecx,14h; call rdi` — correct |
| A hand-written assembly call with the argument registers set explicitly | Identical result, so the call site is not at fault |
| Single-argument exports reading RCX and EDX | Both correct |
| The exported function's result | Always `first argument + 1` |

The decisive experiment was a byte patch of the produced image:

| Bytes at `.text+6` | Instruction | Result for `f(20, 21)` |
|---|---|---|
| `8B C1 03 D0 83 C0 01 C3` | `add edx, eax` | **21** |
| `8B C1 01 D0 83 C0 01 C3` | `add eax, edx` | **42** |

---

## The root cause

```
03 D0   ADD EDX, EAX      ; opcode 03 is "ADD r32, r/m32"
```

**Opcode `03` is `ADD r32, r/m32`.** In that form the **reg** field names the
**destination** and the **r/m** field names the **source**. With `ModRM = 0xD0`
that is `reg = 010 (EDX)`, `r/m = 000 (EAX)`, so the instruction is
**`ADD EDX, EAX`**.

It adds EAX into EDX and leaves EAX alone. The fixture then ran
`add eax, 1`, producing `20 + 1 = 21` — exactly the observed result.

The form that adds EDX **into** EAX is opcode `01`, which is `ADD r/m32, r32`:
with `ModRM = 0xD0` that is `r/m = EAX` (destination), `reg = EDX` (source),
i.e. **`ADD EAX, EDX`**.

The fix in the fixture was a single byte:

```diff
- 0x03, 0xD0,   // add eax, edx   (actually: add edx, eax)
+ 0x01, 0xD0,   // add eax, edx   (opcode 01 is ADD r/m32, r32)
```

With that change `RAWR_NATIVE_LINKER_CERT_001` and gate C06 both pass, and the
export returns the sum as intended.

---

## What this says about the linker

**Nothing was wrong with the linker.** The image it produced was correct in
every respect that was checked:

- the export directory was byte-perfect against the PE specification
- the loader resolved the export and the single-argument exports behaved
  correctly
- the call site was proven correct by an independently written assembly thunk
- the argument registers were proven correct by two dedicated echo exports

The anomaly was entirely in the byte sequence the test wrote into its own
fixture.

---

## A related defect found alongside it

The upstream assembler has the mirror-image bug: it encodes `add eax, edx` as
`01 C0`, which is `ADD EAX, EAX` — it selects the wrong source register.

```
mov eax, ecx
add eax, edx    ; the assembler emitted 01 C0 = add eax, eax
add eax, 1
ret
```

This is one of the confirmed assembler defects listed in
`RAWRXD_NATIVE_EXE_001.md`. It is a further reason for the compiler to emit
COFF objects directly rather than depending on that assembler.

---

## Gate status after the fix

| Gate | Result |
|---|---|
| C01 C++20 lexer | 97 / 97 |
| C02 COFF object writer | 10 / 10 |
| C03 end-to-end chain | 7 / 7 |
| C04 multi-object linking | 7 / 7 |
| C05 relocations, imports, externals | 5 / 5 |
| C06 DLL generation and export tables | **14 / 14** |
| C08 negative tests and determinism | 10 / 10 |
| `RAWR_NATIVE_LINKER_CERT_001` | 32 / 32 |

**Total: 182 / 182.**

The open item that this investigation was raised for is closed. The C07 gate
(C and C++ compilation with runtime interoperability) remains open and is the
next item on the native toolchain path.
