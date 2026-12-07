# REAPSELF closure execution ledger — 2026-12-07

Repository: `ItsMehRAWRXD/RawrXD`
Execution branch: `codex/reap-standalone-completion`
Scope: standalone REAPSELF reconstruction, bounded memoryless reads, package-only inference.
Publication rule: keep this branch independent; do not merge unrelated IDE or mainline histories. All PASS dispositions require exact-commit evidence.

## Immediate finisher trio

| ID | Implementation | Published commit | Verification |
|---|---|---|---|
| F01 | Replace per-request REAPSELF telemetry flushing with one atomic snapshot claim per 20 block requests; reset sampling state for each opened package | `801e4660e2ad687e6a87635883689cb8fbd5aa2d` | Regression pending |
| F02 | Add deterministic interval-boundary and concurrent single-claim regression coverage | `e9f8ef176915fc062b7d7a628e5f4a89bc179021` | Regression pending |
| F03 | Fix the source-equivalence fixture's missing `<map>` include and reject overflowing logical tensor ranges before offset addition | `785dd8fed31df05e1400375d7f4c07b9c936f082` | Fixture target/wiring and runtime pending |

Additional CI commit: `8e453c71d3be5cea5ed8ec1652f9850205b2ca91` adds a dependency-free GCC/Clang regression workflow for `reapself_package_directory_regression`.

The standalone regression run is queued at publication time. The native Win32 no-dependency workflow has a separate known failure: `runtime_graph_executor.cpp` includes `vulkan_compute.h` although the runner has no Vulkan SDK. That is a native-build ownership item and is not counted as a REAPSELF pass.

## Kicker — three 15-implementation batches

These are executable work packages, not completed claims. Existing source and tests must be inspected before each change; already-correct implementations are not duplicated.

### Batch K1 — package format and reconstruction integrity (15)

1. Reconcile the REAPSELF v2 header contract against writer and reader.
2. Validate metadata length and directory accounting with overflow-safe arithmetic.
3. Validate tensor-name length, uniqueness and canonical ordering.
4. Validate tensor logical extents and reject arithmetic overflow.
5. Validate record count, record size and footer consistency.
6. Validate payload offsets and encoded extents before any seek/read.
7. Reject overlapping encoded payload extents.
8. Reject logical gaps and overlapping logical record extents.
9. Validate codec tags and codec-specific field invariants.
10. Validate dictionary references are in-range and structurally legal.
11. Add dictionary-cycle and maximum dependency-depth regression cases.
12. Verify zero-length, exact-boundary and cross-block range reads.
13. Verify truncated header, metadata, directory, payload and footer rejection.
14. Add deterministic corruption fixtures for each codec and require fail-closed decode.
15. Make the source/package equivalence oracle a built, registered test with exact tensor count, descriptor and byte-level comparison.

**Milestone K1:** malformed packages fail closed; valid packages reconstruct every logical byte exactly; the oracle is built and run on the same commit.

### Batch K2 — bounded memoryless execution and ownership (15)

1. Audit aggregate scratch admission across simultaneous block decodes.
2. Account for item vectors, result arrays and shared-block ownership in range admission.
3. Enforce per-block reconstruction limits before allocation.
4. Prove dictionary recursion cannot exceed bounded stack/work limits.
5. Bound in-flight reconstruction entries and joiner wait behavior.
6. Verify cache bytes never exceed the configured cache budget.
7. Verify zero-cache mode reconstructs correctly without retaining decoded blocks.
8. Verify telemetry identity sets remain bounded for arbitrarily long sessions.
9. Verify worker count limits and deterministic override handling.
10. Add cancellation and shutdown behavior for queued and active decode work.
11. Inject allocation failures at directory, block and cache admission points.
12. Verify concurrent independent readers cannot share package state accidentally.
13. Verify close/reopen and failed-open paths release every file and worker resource.
14. Verify package-only reads succeed with original GGUF unavailable.
15. Add sustained bounded-memory tests that report peak scratch, cache and worker counts.

**Milestone K2:** package-only reconstruction remains byte-exact under concurrent, cancelled and memory-constrained workloads, with measured bounded resource use.

### Batch K3 — production inference integration and certification (15)

1. Trace the package-backed tensor provider to the actual Deep2 model-load entrypoint.
2. Verify all required tensor descriptors resolve from REAPSELF metadata alone.
3. Wire bounded logical-range reads into the production quantized-weight path.
4. Verify Q4_K package reads against the canonical source representation.
5. Verify Q6_K package reads against the canonical source representation.
6. Verify embeddings and output-head ranges use the package provider.
7. Verify RMSNorm and projection consumers use the same package identity.
8. Verify attention and KV consumers retain correct logical offsets and lifetimes.
9. Complete the actual zero-copy consumer path or record a precise, fail-closed blocker.
10. Verify device lease producer/consumer ordering against real backend events.
11. Verify device-loss and cancellation release package and GPU resources safely.
12. Run CPU package-only forward parity against the original source model.
13. Run Vulkan package-only forward parity against the CPU/reference oracle.
14. Run multi-token KV and sustained inference with zero hidden GGUF fallback.
15. Produce a same-commit certification receipt containing model/package hashes, executable hash, device identity, parity, fallback counts, resource peaks and test results.

**Milestone K3:** package-only CPU and supported GPU inference are functionally and numerically verified; all fallback and resource ownership paths are explicit; certification is issued only from attributable same-commit evidence.

## Closure law

- Source presence is not production wiring.
- Build success is not runtime reachability.
- Runtime reachability is not byte parity.
- Byte parity is not sustained inference.
- A queued workflow is not a pass.
- No unavailable hardware result is inferred.
- No branch promotion or release is authorized by this ledger.

Current disposition: `PROMOTE=0 CERTIFIED=0 RELEASE=HELD`.

## Follow-on batch checkpoint — 2026-12-07

Execution branch remains `codex/reap-standalone-completion`. This checkpoint records source publication separately from CI/runtime verification.

### Core finisher trio — published

| Core | Implementation | Commit |
|---|---|---|
| C01 | Range reads decode, copy and release one block at a time instead of retaining all decoded blocks for the request | `4ee43dc1e4e0d965b032043096b3ccf3d38068e3` |
| C02 | Reject metadata extents that leave no room for the required tensor-count field before allocating metadata | `fe1ac2422c2f333bc56704974ddf55c4014cca81` |
| C03 | Add the production REAPSC v2 writer, record/tensor/payload validation, canonical tensor-directory order and no-replace staged publication | `d6f2e8ad6f4ca64f028bce9fde0392d385c6f9d1` |

### Kicker K1 — package format and reconstruction integrity

Published implementation and regression work includes:

- Writer/reader REAPSC v2 layout agreement; directory entries are serialized in canonical name order.
- Overflow-safe total serialized-file extent calculation and metadata pre-allocation bounds.
- UTF-8 and embedded-NUL rejection for metadata and tensor names.
- Codec-specific field validation for RAW, ZERO, CONSTANT, REPEAT, DICTIONARY, DELTA, BITPACK, ENTROPY, RLE and LZ.
- Exact payload ownership, record ownership, logical overlap/gap checks, dictionary target restrictions and checked range reads.
- Regression coverage for package writer/reader round-trip, no-overwrite behavior, canonical tensor ordering, invalid metadata/names, malformed codec fields, truncated header/metadata/tensor directory/payload/footer, exact-boundary reads, zero-length reads, logical gaps and multi-block reads under a bounded scratch budget.

**K1 is not certified complete.** Remaining closure includes a built and registered source-GGUF/package byte-equivalence oracle, per-block and whole-package integrity evidence, and exact corruption/fail-closed coverage for every codec. No checksum guarantee is inferred from structural validation alone.

### Kicker K2 — bounded memoryless execution and ownership

Published implementation work includes:

- Strict worker-count override parsing and bounded worker defaults.
- Serialized lazy worker-pool initialization.
- Wake-all completion notification for concurrent pool callers.
- A 64-entry bound on distinct in-flight block identities while preserving joins to existing identities.
- Stop-token cancellation for logical range reads.
- Shared lifecycle leases for range reads, prefetch, device decode and worker-pool operations; close waits for active operations.
- Regression coverage for concurrent pool callers, cancelled reads and close during a deliberately delayed entropy decode.

**K2 remains in progress.** Sustained bounded-memory measurements, allocator-failure injection, worker shutdown stress and full cache/in-flight resource accounting still require verification.

### Kicker K3 — production inference integration and certification

Not promoted by this checkpoint. The package writer/reader round-trip is not evidence that the package-backed tensor provider is connected to the production Deep2 model-load path, nor does it prove Q4_K/Q6_K, KV, Vulkan, multi-GPU, zero-copy or sustained inference parity.

### Verification state at this checkpoint

- Source implementation HEAD before this ledger-only commit: `83157ba63138dcafcba28ae4d08f91c390b83f70`.
- Ledger-only branch HEAD: `221fe94ba8457a1bdeaadf9e0a7f68702f6b6634`.
- REAPSELF standalone regression workflow for the implementation HEAD: queued at publication time.
- Native Win32 no-dependency workflow for the implementation HEAD: queued at publication time.
- No build or CTest result is claimed for this HEAD.
- `PROMOTE=0 CERTIFIED=0 RELEASE=HELD`.

The next action is to let the exact-HEAD GCC/Clang workflow run, fix any compile or regression failures, and then continue K1/K2/K3 without treating publication as acceptance.
