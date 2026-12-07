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
