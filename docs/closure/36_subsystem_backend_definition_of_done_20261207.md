# RawrXD — complete 36-subsystem / backend definition of done

This is the complete subsystem and non-subsystem acceptance inventory from the December 7, 2026 closure audit, preserved in numbered order. It includes Beaconism, REAP, REAPSELF, Deep2, all inference and provider backends, IDE/agent tooling, native launcher, ROM/emulator, build, CI, security and independent release certification.

**Interpretation:** Each checklist requirement below is a *completion target*, not a claim of implementation, passing tests or release readiness. The historical narrative in the audit reflects its inspection snapshot. Re-check source and CI at the exact release commit. Legacy source-level closure associates 90/90 targets but certifies 0/90 hardware/runtime acceptance requirements until evidence exists.

**Related:** [300 priority targets (20 batches)](./20_batch_300_target_priority_execution_20261207.md) · [465 complete acceptance targets (31 batches)](./31_batch_465_target_ledger_20261207.md) · [GitHub master issue #146](https://github.com/ItsMehRAWRXD/RawrXD/issues/146).

**Critical release gates:** (1) CPU/reference and native logits parity; (2) GPU entropy and SSM/MoE correctness; (3) Beaconism concurrent lifetime and memory bounds; (4) actual Windows native GUI startup; (5) end-to-end IDE agent workflow; (6) clean build, no linked production stubs, complete CTest and bounded soak; (7) reproducible, SHA-bound certification artifacts. Keep promotion disabled if any are unproven.

---

## 1. Beaconism — complete definition of done

Beaconism should not be called complete until all of these are closed:

1. Residency admission is generation/epoch qualified everywhere.
2. Temporary-host allocation and retirement use matching generations.
3. Stale lease release cannot affect a replacement allocation.
4. Pinned tensors cannot be evicted.
5. Shared/coalesced residency has correct refcounts.
6. Concurrent acquisitions of one tensor coalesce correctly.
7. Async prefetch has bounded outstanding work.
8. Shutdown cancels/drains all prefetch/acquisition futures.
9. Destruction cannot race outstanding callbacks.
10. Lock ordering is documented/tested and deadlock-free.
11. Observer callbacks can safely re-enter.
12. RAM accounting includes mapped/alignment overhead.
13. VRAM accounting includes externally reserved allocations.
14. Failed admission leaves accounting/state unchanged.
15. Eviction is deterministic under budget pressure.
16. Predictive prefetch cannot starve demand loads.
17. Device-resident leases survive only their valid epoch.
18. GPU quarantine removes unsafe devices from placement.
19. Re-admission requires a clean device/runtime state.
20. Dual-GPU placement maintains ownership information.
21. Cross-GPU migration/reconstruction has explicit ownership.
22. CPU fallback releases GPU reservations correctly.
23. Decode cancellation releases every Beaconism reservation.
24. REAPSELF reconstruction uses Beaconism rather than bypassing budgets.
25. L1 cache and Beaconism accounting cannot double-count memory.
26. L2 cache lifetime is independent from RAM/VRAM leases.
27. Evidence ledger rejects reserved-key injection.
28. Evidence fields reject control/newline/separator injection.
29. Malformed findings fail closed.
30. Ledger/report capacity overflow fails closed.
31. Session reset clears previous evidence and invalid flags.
32. Receipts bind generation, model/package identity and device.
33. Stress test thousands of acquire/release cycles.
34. Stress concurrent model/request sessions.
35. Stress cancellation during prefetch/decode.
36. Stress memory exhaustion.
37. Stress device loss/quarantine.
38. Prove zero outstanding leases after shutdown.
39. Pass Windows residency CTests.
40. Pass actual R9700/RX 7800 XT pressure testing.
41. Produce bounded RAM/VRAM receipt.
42. Produce race/deadlock/lifetime receipt.
43. Publish Beaconism certification artifact.

**Beaconism's remaining risk is now primarily concurrency/runtime certification, not basic architecture.**

---

# 2. REAP — model reduction/compression

REAP itself needs:

1. Strict GGUF parsing.
2. All supported GGUF tensor types.
3. Shard enumeration and case-preserving identity.
4. Correct tensor-offset arithmetic.
5. Overflow-safe size calculations.
6. Expert/router discovery.
7. Static reduction policy.
8. Dynamic/calibrated policy where enabled.
9. Preserve mandatory dense tensors.
10. Preserve architecture metadata.
11. Preserve tokenizer.
12. Preserve chat/template metadata.
13. Correct expert remapping.
14. Correct router remapping.
15. MXFP4 support.
16. Q4/Q5/Q6/etc. supported paths.
17. Deterministic reduction.
18. Reproducible output hash.
19. Explicit reduction manifest.
20. No silent tensor loss.
21. No invalid zero-sized tensors.
22. Physical package validation.
23. Original-vs-reduced structural comparison.
24. Original-vs-reduced forward parity measurement.
25. Coherent generation acceptance.
26. Quality regression suite.
27. Multiple architectures, not only one model.
28. GPT-OSS certification.
29. Nemotron certification.
30. Qwen-family certification.
31. Kimi/DeepSeek-family testing where supported.
32. Failure receipts when requested target size is semantically unsafe.
33. Never call structural success semantic success.
34. Release-format/version compatibility.
35. Final independent REAP certification.

The important remaining REAP question is **semantic preservation at aggressive reduction**, especially the historical 24/128 GPT-OSS expert result.

---

# 3. REAPSELF — self-contained model packages

This has a particularly concrete completion path:

1. Strict package header.
2. Version compatibility.
3. Directory bounds.
4. Block-offset validation.
5. Block-size validation.
6. Zero-length rejection.
7. Null-source rejection.
8. Logical-offset overflow rejection.
9. Per-block checksum.
10. RAW validation.
11. ZERO validation.
12. CONSTANT validation.
13. REPEAT validation.
14. DICTIONARY validation.
15. BITPACK validation.
16. DELTA validation.
17. RLE validation.
18. LZ validation.
19. ENTROPY validation.
20. Canonical metadata/reference fields.
21. CPU entropy decoder exactness.
22. Fenwick rescaling exactness.
23. **GPU entropy decoder CPU parity.**
24. Corrupt block rejection.
25. Streaming encoder ownership.
26. Streaming decoder ownership.
27. Empty-package rejection.
28. Atomic finalization.
29. Sharded package identity.
30. Byte-exact tensor reconstruction.
31. Package-only loading with original GGUF absent.
32. L1 cache bound.
33. L1 counter overflow/saturation.
34. L2 identity.
35. L2 integrity hash.
36. Atomic L2 publication.
37. Crash recovery.
38. Async decode.
39. Cancellation.
40. Device lease integration.
41. Zero-copy reconstructed tensor consumption.
42. Beaconism integration.
43. CPU package-only inference.
44. Vulkan package-only inference.
45. Coherent generation.
46. Long-context generation.
47. Multi-session use.
48. Memoryless/no-original-file acceptance.
49. Performance comparison against GGUF.
50. Release certification.

**Largest known REAPSELF technical gate:** GPU entropy decoding must become genuinely parity-correct rather than relying on CPU fallback.

---

# 4. Deep2 inference runtime

Deep2 completion requires:

1. Model load/unload lifecycle.
2. Request-scoped contexts.
3. Cancellation.
4. DecodeState reset.
5. KV metadata reset.
6. Invalid decode-start rejection.
7. Position overflow protection.
8. Multi-position decode.
9. UTF-8 streaming accumulator.
10. Invalid UTF-8 handling.
11. Tokenizer correctness.
12. Embedding parity.
13. Norm parity.
14. Q/K/V projection parity.
15. RoPE parity.
16. Attention score parity.
17. Softmax parity.
18. KV read/write parity.
19. FFN parity.
20. MoE router parity.
21. Expert GEMV parity.
22. Residual parity.
23. lm_head parity.
24. Prefill logits parity.
25. Decode logits parity.
26. Argmax parity.
27. Deterministic sampling.
28. Nonfinite rejection.
29. First-divergent-op diagnostics.
30. R19 parity receipt.
31. R20 sustained parity receipt.
32. Multi-token capture.
33. Capture progress reporting.
34. Truncated/trailing-frame rejection.
35. Cold benchmark.
36. Warm benchmark.
37. Sustained TPS.
38. Long-context test.
39. Concurrent requests.
40. Cancellation under load.
41. Clean shutdown.
42. Reference-vs-native coherent generation.
43. Production certificate.

**This remains the project's critical path.**

---

# 5. Vulkan backend

Needs full closure of:

1. Device enumeration.
2. Exact adapter identity.
3. Zero PCI-ID rejection.
4. R9700 selection.
5. RX 7800 XT selection.
6. Buffer allocation.
7. Descriptor lifetime.
8. Command-buffer lifetime.
9. Fence/timeline handling.
10. Upload/download.
11. Persistent tensor residency.
12. Q4_K GEMV.
13. Q6_K GEMV.
14. Other advertised quant formats.
15. FP16/FP32 paths.
16. Fused quant GEMV.
17. Bounded command submissions.
18. Attention kernels.
19. RoPE.
20. Norm.
21. activation kernels.
22. MoE routing.
23. **Safe native Vulkan MoE without device loss.**
24. SSM input projection.
25. **SSM depthwise causal conv1d.**
26. SSM state update.
27. GPU entropy decode.
28. Async entropy ticket completion.
29. Zero-copy REAPSELF consumer.
30. Cancellation.
31. Device-loss cleanup.
32. Quarantine.
33. Re-admission.
34. Shader parity tests.
35. R9700 certification.
36. 7800 XT certification.

---

# 6. Multi-GPU backend

1. Stable adapter identities.
2. Layer-placement planner.
3. R9700/7800 XT assignment.
4. Per-device residency budgets.
5. Cross-device synchronization.
6. Transfer ownership.
7. KV ownership.
8. REAPSELF leases per device.
9. Device failure isolation.
10. Quarantine only failing GPU.
11. Rebalance/fallback.
12. No duplicate tensor uploads.
13. Concurrent requests.
14. Sustained generation.
15. Actual dual-GPU certification.

---

# 7. CPU backend

Needs explicit certification for:

- scalar reference correctness;
- SIMD paths;
- Q4/Q6/etc. dequant/GEMV;
- attention;
- MoE;
- SSM;
- entropy decoding;
- tokenizer;
- deterministic reference logits;
- thread scaling;
- fallback correctness;
- no stale historical linker stubs being used as production implementations.

That last point matters because the repository still contains historical **stub/link-closure source trees**. They must either be outside production targets or replaced by genuine implementations.

---

# 8. Model architecture layer

Every advertised architecture needs:

1. Metadata parser.
2. Tensor-name mapping.
3. canonical layer indexing.
4. dimensional validation.
5. GQA arithmetic overflow protection.
6. KV capacity protection.
7. tokenizer mapping.
8. architecture-specific attention.
9. architecture-specific FFN/MoE.
10. architecture-specific SSM where applicable.
11. reference model.
12. known prompt.
13. CPU generation.
14. GPU generation.
15. parity receipt.

That means GPT-style dense, Llama/Qwen, Nemotron, GPT-OSS/MoE, SSM/Mamba-like paths, etc. should each have an explicit support matrix rather than relying on “loads successfully.”

---

# 9. Out-of-core / paging backend

1. File-backed tensor identity.
2. transactional patch publication.
3. rollback.
4. bounded replacement memory.
5. patch removal.
6. patch toggle restoration.
7. concurrent readers.
8. mapping lifetime.
9. cache eviction.
10. Beaconism integration.
11. failure recovery.
12. stress test.

Recent commits are actively hardening this area.

---

# 10. KV-cache subsystem

Complete only after:

- reset;
- position bounds;
- sequence isolation;
- cancellation reset;
- model unload reset;
- request unload reset;
- prefill→decode transition;
- long-context wrap protection;
- concurrent sessions;
- CPU/GPU parity;
- multi-GPU ownership;
- deterministic regression tests.

---

# 11. Tokenizer / streaming output

Needs:

- tokenizer metadata validation;
- encode/decode parity;
- special tokens;
- templates;
- incremental UTF-8;
- split multibyte characters;
- invalid Unicode;
- replacement behavior;
- cancellation mid-character;
- EOS;
- stop sequences;
- streaming API parity;
- MiniMax/other troublesome tokenizer runtime tests.

---

# 12. Local/OpenAI-compatible server backend

Repository contains Deep2/API/server implementations. Completion means:

1. server lifecycle;
2. `/models`;
3. completion;
4. chat completion;
5. streaming/SSE;
6. cancellation;
7. concurrent clients;
8. malformed request handling;
9. model admission errors;
10. tool calls;
11. authentication where exposed;
12. timeout;
13. clean shutdown;
14. package-only model serving;
15. sustained benchmark.

---

# 13. Colibri backend

Existing evidence suggests this is relatively mature, but final closure still needs:

- discovery;
- connection;
- generation;
- SSE;
- cancellation;
- reconnect;
- timeout;
- malformed responses;
- UI selection;
- agent integration;
- repeatable acceptance receipt.

---

# 14. Agentic backend

Needs full:

1. model selection;
2. conversation state;
3. system prompt;
4. tool schema;
5. tool authentication;
6. permission policy;
7. execution;
8. stdout/stderr capture;
9. exit codes;
10. cancellation;
11. timeout;
12. malformed tool calls;
13. repeated tool loops;
14. loop limits;
15. workspace/file operations;
16. terminal operations;
17. browser operations;
18. debugger operations;
19. ScreenPilot operations;
20. receipts/audit trail;
21. cold reliability;
22. warm reliability;
23. long-running agent task;
24. recovery after tool failure.

---

# 15. IDE/editor core

1. open/save/save-as;
2. dirty-state tracking;
3. encoding;
4. tabs;
5. document identity;
6. failed-load rollback;
7. undo/redo;
8. search/replace;
9. large files;
10. syntax highlighting;
11. language services;
12. project/workspace;
13. recent files;
14. settings;
15. terminal;
16. build;
17. run;
18. debugger;
19. AI chat;
20. agent mode;
21. model selector;
22. errors/diagnostics;
23. shutdown/restart;
24. crash recovery;
25. end-to-end acceptance.

The newest IDE commit specifically hardened failed editor loads, so this subsystem is still receiving correctness fixes.

---

# 16. DAP/debugger

Needs:

- launch;
- attach if advertised;
- breakpoints;
- conditional breakpoints if advertised;
- step in/out/over;
- continue;
- pause;
- variables;
- stack;
- threads;
- stdout/stderr;
- working directory;
- executable arguments;
- termination;
- restart;
- stale-session cleanup;
- repeated sessions;
- acceptance test.

---

# 17. Integrated terminal

- process creation;
- cwd;
- environment;
- stdin;
- stdout;
- stderr;
- exit status;
- Unicode;
- cancellation;
- resize;
- repeated sessions;
- shell selection;
- no orphan processes.

---

# 18. Browser/WebView backend

- HTTPS;
- navigation;
- DOM title/body;
- JS bridge;
- navigation errors;
- certificate behavior;
- cancellation;
- browser-tool calls;
- session isolation;
- shutdown;
- packaging of WebView dependency where required.

---

# 19. ScreenPilot / vision

This remains distinct from simple screenshot transport:

1. capture.
2. transport.
3. session authentication.
4. permission policy.
5. screenshot freshness.
6. coordinate mapping.
7. DPI scaling.
8. multi-monitor.
9. image→vision model.
10. **actual vision inference**.
11. structured observation.
12. action planning.
13. mouse.
14. keyboard.
15. safety/approval modes.
16. cancellation.
17. stale-frame rejection.
18. end-to-end see→reason→act acceptance.

Transport passing is **not** vision completion.

---

# 20. Sunshine engine

The repository inventory currently surfaced mainly Sunshine reference assets rather than enough live production code for me to certify this as an integrated subsystem.

For it to count as complete:

- identify canonical implementation;
- build target;
- IDE integration;
- configuration;
- lifecycle;
- streaming/display pipeline;
- input path if applicable;
- authentication/security;
- error handling;
- tests;
- actual Windows runtime acceptance;
- package it with the intended release.

This needs a focused source audit before assigning a percentage.

---

# 21. Emulator subsystem

The repository has an explicit emulation subsystem document plus assorted emulator material. Production completion needs:

- define exactly what RawrXD's emulator promises;
- canonical implementation instead of archived/extracted reference code;
- CPU/device abstraction;
- memory model;
- loader;
- execution;
- traps/errors;
- deterministic tests;
- IDE integration;
- debugger integration;
- packaging;
- supported-target matrix;
- real workload acceptance.

---

# 22. REAP ROM / model ROM

Your calibration tree contains ROM manifests/runtime plans, but production closure requires:

- formal ROM format/version;
- deterministic generation;
- original-model identity;
- reconstruction metadata;
- integrity hash;
- loader;
- architecture validation;
- REAPSELF integration;
- Deep2 integration;
- corruption rejection;
- migration/version handling;
- memoryless reconstruction;
- exactness/quality definition;
- runtime tests;
- release certification.

---

# 23. Model loader

Needs one canonical route for:

- GGUF;
- sharded GGUF;
- REAP;
- REAPSELF;
- ROM;
- metadata;
- tokenizer;
- architecture dispatch;
- CPU/GPU selection;
- admission;
- progress;
- cancellation;
- errors;
- unload/reload.

Legacy loaders should either delegate to that route or be retired.

---

# 24. Hotpatching / runtime patch subsystem

This deserves explicit scrutiny because historical repository areas contain link-closure/stub implementations.

Completion requires:

- real implementations behind production symbols;
- transactional application;
- rollback;
- bounds;
- model identity;
- thread safety;
- active-request behavior;
- cache invalidation;
- GPU residency invalidation;
- tests;
- no placeholder/no-op production symbols.

---

# 25. TTS

Repository has native TTS implementation/tests. Final gates:

- initialization;
- voice selection;
- text input;
- Unicode;
- cancellation;
- repeated synthesis;
- IDE/agent route;
- device errors;
- cleanup;
- acceptance receipt.

---

# 26. Configuration subsystem

- defaults;
- persisted settings;
- environment overrides;
- CLI overrides;
- invalid values;
- model paths;
- GPU choice;
- server endpoints;
- agent permissions;
- no accidental machine-specific hardcoded paths;
- migration between versions.

---

# 27. Launcher/original architecture

This is much closer now, but actual acceptance remains:

- canonical CMD;
- canonical PowerShell;
- native-first binary discovery;
- MSVC layout;
- Clang layout;
- historical layout;
- explicit `BuildDir` isolation;
- IDE/CLI separation;
- correct arguments;
- exit-code propagation;
- missing-binary failure;
- paths containing spaces;
- fresh Windows checkout;
- **actual GUI startup**.

Only after that should “original launcher restored” become certified.

---

# 28. Build system

Every intended production target must:

- configure from clean checkout;
- build Release;
- build without accidental archived source inclusion;
- have correct include dependencies;
- correct linker dependencies;
- zero unresolved externals;
- zero production placeholder stubs;
- deterministic feature switches;
- tests registered with CTest;
- install/package correctly.

---

# 29. CI

The burst of queued workflows is now itself something to clean up.

CI completion:

1. consolidate duplicate push-trigger runs where possible;
2. Win32 native gate;
3. closure regression;
4. multi-platform compile;
5. CTest JUnit;
6. artifact retention;
7. source SHA attached to results;
8. negative tests;
9. failure logs retained;
10. release workflow;
11. required branch checks;
12. no certification from queued/skipped jobs.

---

# 30. Packaging / distribution

- clean Release binaries;
- runtime dependencies;
- Vulkan requirements;
- WebView requirements;
- configuration;
- licenses;
- model/package locations;
- version metadata;
- installer/portable distribution as intended;
- uninstall/update behavior;
- SHA-256;
- reproducible manifest;
- fresh-machine smoke test.

---

# 31. Security / Carmilla / RawrZ

If these are advertised production features, they need their own evidence rather than marketing claims:

- exact algorithms;
- key lifecycle;
- nonce handling;
- authentication;
- corruption rejection;
- wrong-key rejection;
- package integration;
- no embedded secrets;
- memory cleanup where meaningful;
- fuzz/malformed input tests;
- dependency/security inventory;
- cryptographic claims accurately worded.

---

# 32. Dependency/no-dependency claim

If RawrXD is advertised as “zero dependency,” define that precisely.

The repo visibly contains/uses technologies such as Vulkan and WebView/third-party source trees. The release should distinguish:

**statically incorporated**, **OS-provided**, **driver/runtime requirement**, and **externally installed dependency**.

Then generate the dependency inventory automatically from the actual shipping binary.

---

# 33. Legacy/stub/dead-code closure

This is an important non-subsystem project-wide task.

The repository contains historical files explicitly describing things such as `unlinked_symbols_batch_*`, `link_symbols_impl`, and `gold_link_closure` as stub/link-closure implementations.

Before 1.0 certification:

1. enumerate every production-linked symbol;
2. find NO-OP/default placeholder implementations;
3. determine whether each is reachable;
4. replace reachable placeholders;
5. exclude archival stubs from production builds;
6. remove duplicate competing implementations;
7. compile/link cleanly;
8. add behavioral tests for every replaced stub.

**Zero linker errors alone is not enough if a stub merely satisfies the linker.**

---

# 34. Performance

Certification should record, not merely optimize:

- model load time;
- package load time;
- cold prefill;
- warm prefill;
- decode TPS;
- long-context TPS;
- RAM peak;
- VRAM peak;
- GPU submissions/token;
- cache hit ratio;
- reconstruction throughput;
- single GPU;
- dual GPU;
- CPU fallback;
- concurrent agents.

---

# 35. Stability

Minimum release soak:

- repeated model load/unload;
- hundreds/thousands of generation requests;
- cancellation storm;
- agent tool storm;
- IDE open/close;
- GPU memory pressure;
- malformed packages;
- corrupted cache;
- device-loss simulation where feasible;
- no resource growth;
- no orphan threads/processes;
- no stale leases;
- no nonfinite logits.

---

# 36. Production certification — the final gate

This is what converts everything above from “implemented” to **finished**.

For the exact release SHA:

1. clean checkout.
2. Windows x64 Release build.
3. zero unresolved production symbols.
4. dependency inventory.
5. complete CTest.
6. REAPSELF package tests.
7. CPU reference inference.
8. R9700 inference.
9. RX 7800 XT inference.
10. dual-GPU inference.
11. R19 parity.
12. R20 sustained parity.
13. coherent generation.
14. long-context test.
15. RAM/VRAM bounds.
16. IDE startup.
17. terminal.
18. DAP.
19. browser.
20. agent tool execution.
21. ScreenPilot capture.
22. vision inference if advertised.
23. launcher from clean machine.
24. package/install.
25. binary hashes.
26. model hashes.
27. source SHA.
28. artifact sizes.
29. failure/fallback inventory.
30. signed/frozen release manifest.

Then—and only then—mark the corresponding Issue #146 boxes complete.
