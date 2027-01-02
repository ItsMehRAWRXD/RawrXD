# Wave 2 — real multi-language synthesis pipeline

Starting point: wave 1 draft branches, RawrXD 49ae246ae76bd4d06acf6f0429575d2141d6d7b3 and GenesisAI fd697f37a31114e6ed12ba3e01da553842f63e8f (same source blobs).

## Production changes

- Keep the Windows support implementation intact while allowing the platform-independent C API declarations to compile on a hosted non-Windows system.
- Replace strict-aliasing-invalid binary64 type punning with byte-preserving conversions in both AixdIr and language synthesis. Parse checked signed integer literals, including the exact signed minimum; reject overflowing integer literals without truncation. Refuse float emission when its fixed decimal formatter cannot represent the magnitude safely.
- Expose indexed array-function evaluation through the real AixdIr evaluator. Previously the language layer ignored the requested function index and always called the sum/first function. Preserve the existing legacy sum entry point.
- Lower integer division and remainder into Python according to the IR's truncation-toward-zero semantics (not Python floor semantics). Use single operand evaluation. JavaScript/TypeScript integer division now uses Math.trunc, while logical operators lower to boolean results in Python and JS/TS.
- Enable read-only Python array synthesis through actual length, index, expression and loop emitters. Reject negative indexes and the unsupported mutating-array subset. Use per-loop bounded counters instead of shared flags; reaching the loop budget with a live condition raises an exception rather than returning a partial result. Check generated helper-name collisions and Python keywords.
- Generate C/C++ forward declarations, including no-argument prototypes, to allow forward composition. Emit the signed minimum as a valid signed C expression.
- Preserve the Windows zeroing routine in Python natural-language synthesis, add missing unary negation emission, and reject ambiguous list or unary requests with incorrect arity.

## Reproducible independent acceptance
From the candidate checkout:

    python tests/genesis_py_scalar_portable.py
    python tests/genesis_synthesis_pipeline_portable.py
    python tests/genesis_synthesis_pipeline_portable.py --ubsan

The pipeline test compiles the **actual** production C modules (gv3_aixd_ir.c, gv3_lang_synth.c, gv3_py_synth.c) with real headers and no undefined external symbols; only a sizeof ABI probe is test glue. Neither a Windows emulator nor a stubbed interpreter is used. Independent Python oracles check fresh signed, nonlinear, branch, nested loop, forward-call and array cases. Real generated C/C++ shared libraries, Python functions and JavaScript in Node are executed against those oracles.

- 15 typed fixtures, 2,175 IR cases.
- 2,175 generated C and 2,175 generated Python evaluations, 1,409 C++ and 2,164 JS evaluations. These overlap the 2,175 IR inputs and are separate language-execution crosschecks, not additional unique tasks. JavaScript cases are limited to its safe-number domain.
- 128 independent binary64 IR evaluations (not generated HLSL execution).
- 16 existing native-C Python synthesis selftests, plus 960 independent natural-language Python execution checks.
- 5 IR and 3 Python domain refusals, 9 invalid specifications, 20 undersized output buffers and 3 natural-language arity/signature refusals.
- Same counts with UBSan. The wave 1 scalar suite also re-passed unchanged (25,623 vectors including 2,888 refusals).

JSON receipts record complete source and test SHA-256 hashes, toolchain versions and counts. Scope is successful, representable inputs and the tested refusal classes; unbounded overflow behavior and all other generated languages are not established.

## Gate disposition
FG144/FG145/FG146/FG147, GEN02 and the regression sub-check of PAR08: partial implementation/portable evidence. FG144/FG147 use typed IR rather than the native CLI. GEN01 induction and GEN12 repository-scale work are not established by explicit specifications. The official 180-gate ledger and 44 proposed extensions retain their prior acceptance dispositions. No new gate is certified.

## Remaining evidence
Build/link the actual canonical Windows/MSVC/MASM executable on the user's machine, confirm import and zero-CRT constraints, rerun existing native language/IDE tests and all canonical regressions. In particular confirm compatibility of the newly generated Python while form with any downstream native Python-subset parser; CPython execution passes, but downstream native re-import was not tested. TypeScript lowering shares changes but no TypeScript compiler was available; Java/C#/Rust/MASM/HLSL targets, full context, dialogue persistence, GPUs, release and commercial acceptance are not verified.

PROMOTE=0 CERTIFIED=0 RELEASE=HELD
