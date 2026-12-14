# Genesis FG076–FG110 — Batch 4 of 6

Standalone implementation candidate extending Batch 3's checked mathematical kernel. The exact original numbered FG076–FG110 titles were not recoverable; the 35 IDs are preserved with a **provisional** capability mapping in MILESTONES.tsv. Do not treat this ledger as an authoritative roadmap replacement, or as certification of all 35 items.

## Contents and boundaries

- `native/genesis_fg_accel.asm`: five new independent leaf MASM exports, no external calls or mutable global state. The byte reduction uses baseline x64 SSE2; other routines are scalar. No speedup or GPU claim.
- `native/genesis_fg_math.asm`: inherited Batch 3 source, included for checked arithmetic. Do not link duplicate providers when integrating.
- `include/genesis_fg4.hpp`, `src/genesis_fg4.cpp`: C++20 reference host. Not a zero-CRT production engine.
- `tests/test.cpp`: real Release tests, explicit CHECK assertions, randomized differential trials, negative tests and controlled learning fixture.
- `local/`: translator, generated Intel syntax assembly, actual build and CTest receipts.

Execution is deliberately narrow: explicit caller approval for each request, arithmetic opcode allowlist, session-local request ID deduplication and caller-selected budget. No shell, network, file operations, arbitrary function pointers, or unattended external actions. Approval is a trusted caller assertion, not user identity authentication. A submitted valid request consumes one work unit even if arithmetic fails; denied/duplicate/over-budget requests consume none. Receipt capacity is 256 accepted IDs per session, no eviction. Session and learner instances are single-threaded; external synchronization is required if shared. Host allocation failures propagate as exceptions; no native admission or process isolation claim.

Learner is a bounded 32-token bigram count table. Input is explicitly tokenized, at most 4096 tokens per observation; batches do not bridge their boundaries. Unknown tokens reject an observation before mutation; counts saturate; generation never wraps. Explicit halving provides a simple recency mechanism, not semantic forgetting. Strategy ranking compares supplied success ratios exactly, then cost, then ID. It does not choose or invoke external actions. The checkpoint is 4108 bytes, magic FG41, uint64 generation, 1024 little-endian uint32 counts. It is structurally validated only, **not authenticated or checksummed**, not atomic on disk, not a new RAMF version. Do not accept untrusted production checkpoints without canonical integrity and semantic validation.

## Native ABI

Microsoft x64 calling convention; lengths and spans must be validated by the caller. No allocation or OS calls. Zero-length read spans may be null. Nonzero spans must be readable; budget pointer must be writable if nonnull, exclusive access required.

| Export | Contract |
|---|---|
| Genesis_FgCharge | uint64 budget pointer, amount; 1 if charged, 0 without mutation otherwise |
| Genesis_FgSumBytes | byte pointer, length <= 2^56-1; uint64 sum, SSE2 16-byte blocks and scalar tail |
| Genesis_FgDotI16 | two int16 spans, count <= 2^32-1; exact signed int64 dot |
| Genesis_FgIntersectCount | two uint64 spans, count <= 2^58-1; exact number of intersecting set bits |
| Genesis_FgSatAdd32 | two uint32 operands; saturating sum |

## Local verification (executed)

```
python3 local/translate_masm.py
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_ASM_COMPILER=clang
cmake --build build
ctest --test-dir build -V --output-on-failure
```

Linux x86-64 with translated assembly and Microsoft ABI calls: 4/4 groups pass. 1000 randomized trials, 5000 independent native comparisons and five explicit edge cases. Controlled held-out sequence: trained 4/4, untrained 0/4 (four abstentions). Drift, structural restore rollback, approval, duplicate IDs, capacity, budget and checked arithmetic passed. This is an algorithm unit-test fixture, not real-corpus or frontier behavioral evaluation. Translation does not validate ML64 grammar, PE linking or Windows ABI integration.

## Windows reproduction (not executed)

From a VS x64 Native Tools prompt:

```
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win
ctest --test-dir build-win -V --output-on-failure
```

Before integrating: recover authoritative FG titles, verify FG005 and Batch 2/3 gates independently, reconcile symbol ownership and RAMF, port reference code to MASM, run ML64 and authoritative RawrXD CTest, and measure actual representative throughput. No upstream branch checked out or modified, no remote publication, no promotion. GPU dispatch, parallel scheduling, external tool integration, authenticated authorization and integrated continual learning are open. No transformers or external inference runtimes introduced.
