# Genesis FG041–FG075 — Batch 3 of 6

Standalone candidate increment for the recovered Genesis frontier roadmap. Batch 2 used a standalone reference host with native integrity and graph kernels; this increment follows the same separation. It neither modifies nor depends on an unverified RAMF extension. The authoritative production ABI, branch tip and previous package have not been integrated or built here. This is not a certification of 35 gates.

## Contents

- `native/genesis_fg_math.asm`: five real, leaf Microsoft x64 ABI functions; no external calls, imported models, global mutable state or transformer dependency.
- `include/genesis_fg.hpp`, `src/genesis_fg.cpp`: C++20 executable reference algorithms. Standard library is a reference-host dependency; this is not a zero-CRT native executable.
- `tests/test.cpp`: four CTest suites, including deterministic randomized cross-checks and negative cases. Tests use explicit assertions even in Release.
- `MILESTONES.tsv`: all 35 original IDs, exact candidate limitations, and open work.
- `local/`: syntax translator, translated assembly and actual build/test receipts.

## Native ABI

All lengths and readable/writable spans are caller-validated; no routines allocate memory. `Genesis_FgCheckedOp` uses op 0 add, 1 subtract, 2 multiply, 3 divide; returns 1 on success, 0 on failure, and does not mutate output on failure. Divide truncates toward zero. `Genesis_FgDot` accumulates binary64 products in order. `Genesis_FgStateStep` updates a caller-owned vector with scalar decay and input; `Genesis_FgSgd` subtracts rate times gradient; `Genesis_FgArgMax` returns the first maximum index for finite scores (UINT64_MAX for empty input). Reference wrappers validate shapes and finiteness. Buffers for state/weights and input/gradient must be disjoint or exactly identical, not partially overlapping. Native calls are not a complete public admission API.

## Local reproduction (executed)

```sh
python3 local/translate_masm.py
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_ASM_COMPILER=clang
cmake --build build
ctest --test-dir build -V --output-on-failure
```

Actual Linux x86-64 results: 4/4 CTest groups pass; 1000 randomized independent arithmetic/vector differential trials pass; six invalid op cases preserve the output. Controlled held-out transition fixture accuracy is 1.0 for trained counts and 0.0 for empty counts. This is a unit test, not evidence of general intelligence. Tests also exercise bounded constraint search, evidence rejection, checkpoint stream roundtrip, parser rejections and transactional in-memory edit rollback. The translator makes equivalent Intel-syntax assembly for Linux Microsoft-ABI calls; does not verify ML64 grammar or Windows executable linking.

## Windows (not executed)

From the VS x64 Native Tools command prompt:

```powershell
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win
ctest --test-dir build-win -V --output-on-failure
```

Before production integration: review exported symbol ownership, ABI/finite input assumptions, compiler flags and limits; reconcile with the existing Genesis arithmetic/graph/persistence modules rather than creating a second engine. Keep FG005/FG006–FG040 gates at their existing certification state. Run ML64 and authoritative RawrXD tests, port the reference algorithms to native code and persist the learned state using the canonical RAMF contract. The standalone checkpoint is a proposed FGC1 quoted-text stream, not a RAMF version, not authenticated, and not an atomic file writer. No filesystem edit is performed by verified_edit. Source parsing is deliberately limited to `use module; fn name(args) = integer_expression;`, with no calls, branching, pointers or loops. The reference search is finite and budgeted; does not prove arbitrary theorems. Evidence synthesis only checks exact text, not whether the supplied evidence is true. No production repository was analyzed by this candidate, and no remote changes were made.

## Release policy

No stubs or fabricated pass receipts. Open gates are recorded explicitly in MILESTONES.tsv. No promotion, release, or GitHub publication is claimed. Next batch FG076–FG110 stays queued pending integration decisions.
