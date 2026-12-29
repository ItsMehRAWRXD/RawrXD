# RawrXD — Wave 14, batches 61–80: executable evidence refresh

Pinned integrated feature checkpoint: `c1502db6b451e059df426e8ea3414554aa44903a` (PR #188); production parent `f99776e6d8ab81a7c2191f7bce70fc06f028079d`. This is a 20 × 15 execution rotation tied to the existing [465-target master](./31_batch_465_target_ledger_20261207.md), not another 300 unique requirements and not certification. The [36-subsystem definition](./36_subsystem_backend_definition_of_done_20261207.md) and [48-obligation Beaconism/backend exit matrix](./complete_ide_subsystem_and_backend_exit_matrix_20261207.md) remain authoritative. Prior waves scheduled all 465 IDs; this wave refreshes 300 evidence tasks across all 31 master batches. Remaining 165 IDs are not waived.

## Immediate integration decisions

- PR #188 was reconciled by a two-parent commit retaining the exact newer production tree plus its four non-overlapping feature files. No force update. Re-check mergeability and CI before merging. A moving base can reopen conflicts.
- Review #179/#181 tokenizer overlap, #186 multi-GPU extraction, #191 provider routing, and #190 original-launcher execution. Retain unique changes; do not infer functional success from PR status.
- Execute the actual native GUI via historical launcher on Windows; verify binary identity, process, window and exit. A launcher fixture or PE metadata check alone is insufficient.
- Run outofcore_restore_regression for the reconciled patch rollback change. This wave has not run it. Do not attach invented test receipts.
- For every target below: inspect current active production use site, implement any missing behavior, name a positive/negative test, run at a pinned SHA, attach raw result and artifact identity. Require real GPU/Win32 evidence where applicable. Mark BLOCKED or FAIL when missing. Count only the canonical master ID once; no synthetic passing receipt.

## Allocation

- REAP / REAPSELF: 48 targets
- Deep2 / native compute: 48 targets
- Beaconism / residency: 51 targets
- Original architecture / runtime: 51 targets
- Expanded IDE / tools: 51 targets
- Production release / services: 51 targets

Each batch has three tasks per five selected lanes; the sixth rotates out. Primary 61–70, kicker 71–80.

## Batch 61 — Primary (15 actions)

### Deep2 / native compute

- [ ] **W61.01 / master 02.01** Capture CPU reference prefill logits. Evidence: reference/native capture, first-divergence report, or sustained runtime receipt.
- [ ] **W61.02 / master 02.02** Capture native prefill logits. Evidence: reference/native capture, first-divergence report, or sustained runtime receipt.
- [ ] **W61.03 / master 02.03** Report first-divergent token/op. Evidence: reference/native capture, first-divergence report, or sustained runtime receipt.

### Beaconism / residency

- [ ] **W61.04 / master 03.01** Enforce generation-qualified admission/release. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.
- [ ] **W61.05 / master 03.02** Reject stale/double lease release. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.
- [ ] **W61.06 / master 03.03** Coalesce same-tensor concurrent acquisitions. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.

### Original architecture / runtime

- [ ] **W61.07 / master 04.01** Use actual immutable file-backed tensor bytes. Evidence: active native use-site proof and actual architecture execution/launcher receipt.
- [ ] **W61.08 / master 04.02** Enforce transactional patch publication. Evidence: active native use-site proof and actual architecture execution/launcher receipt.
- [ ] **W61.09 / master 04.03** Reconstruct base before patch reapply. Evidence: active native use-site proof and actual architecture execution/launcher receipt.

### Expanded IDE / tools

- [ ] **W61.10 / master 05.01** Preserve dirty-state across failed save. Evidence: actual Win32 GUI/editor/tool workflow receipt.
- [ ] **W61.11 / master 05.02** Restore active tab selection on load failure. Evidence: actual Win32 GUI/editor/tool workflow receipt.
- [ ] **W61.12 / master 05.03** Validate all tab identity boundaries. Evidence: actual Win32 GUI/editor/tool workflow receipt.

### Production release / services

- [ ] **W61.13 / master 06.01** Parse-check release verification scripts. Evidence: clean build/test/artifact verification receipt.
- [ ] **W61.14 / master 06.02** Reject certification without source SHA. Evidence: clean build/test/artifact verification receipt.
- [ ] **W61.15 / master 06.03** Verify receipt-to-source identity. Evidence: clean build/test/artifact verification receipt.

## Batch 62 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **W62.01 / master 10.01** Freeze CPU range-coder golden vectors. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.
- [ ] **W62.02 / master 10.02** Validate Fenwick update arithmetic. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.
- [ ] **W62.03 / master 10.03** Match Fenwick rescale threshold. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.

### Beaconism / residency

- [ ] **W62.04 / master 11.01** Record exact physical GPU identities. Evidence: per-device allocation/transfer trace and actual split inference evidence.
- [ ] **W62.05 / master 11.02** Assign layers by available VRAM. Evidence: per-device allocation/transfer trace and actual split inference evidence.
- [ ] **W62.06 / master 11.03** Enforce per-device residency limits. Evidence: per-device allocation/transfer trace and actual split inference evidence.

### Original architecture / runtime

- [ ] **W62.07 / master 25.01** Define supported emulated targets. Evidence: emulator state/operation and deterministic execution test.
- [ ] **W62.08 / master 25.02** Load canonical emulator implementation. Evidence: emulator state/operation and deterministic execution test.
- [ ] **W62.09 / master 25.03** Implement memory address model. Evidence: emulator state/operation and deterministic execution test.

### Expanded IDE / tools

- [ ] **W62.10 / master 19.01** Launch debug adapter process. Evidence: real debugger session and process/event trace.
- [ ] **W62.11 / master 19.02** Attach when advertised. Evidence: real debugger session and process/event trace.
- [ ] **W62.12 / master 19.03** Set and clear breakpoints. Evidence: real debugger session and process/event trace.

### Production release / services

- [ ] **W62.13 / master 30.01** Record branch head SHA. Evidence: CI/build dependency/stub/package evidence.
- [ ] **W62.14 / master 30.02** Deduplicate redundant CI triggers. Evidence: CI/build dependency/stub/package evidence.
- [ ] **W62.15 / master 30.03** Compile clean Win32 Release. Evidence: CI/build dependency/stub/package evidence.

## Batch 63 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **W63.01 / master 01.01** Prove package-only reconstruction with original GGUF absent. Evidence: codec/package regression + package-only execution evidence.
- [ ] **W63.02 / master 01.02** Confirm RAW and ZERO codec byte parity. Evidence: codec/package regression + package-only execution evidence.
- [ ] **W63.03 / master 01.03** Confirm CONSTANT and REPEAT codec byte parity. Evidence: codec/package regression + package-only execution evidence.

### Deep2 / native compute

- [ ] **W63.04 / master 08.01** Discover SSM architecture in model metadata. Evidence: SSM reference/state comparison and applicable physical GPU trace.
- [ ] **W63.05 / master 08.02** Map input projection tensor shapes. Evidence: SSM reference/state comparison and applicable physical GPU trace.
- [ ] **W63.06 / master 08.03** Implement depthwise causal conv1d. Evidence: SSM reference/state comparison and applicable physical GPU trace.

### Original architecture / runtime

- [ ] **W63.07 / master 14.01** Parse tokenizer metadata safely. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.
- [ ] **W63.08 / master 14.02** Validate vocabulary size. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.
- [ ] **W63.09 / master 14.03** Preserve architecture special tokens. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.

### Expanded IDE / tools

- [ ] **W63.10 / master 20.01** Create native child process. Evidence: terminal execution and child lifetime/exit receipt.
- [ ] **W63.11 / master 20.02** Apply requested cwd. Evidence: terminal execution and child lifetime/exit receipt.
- [ ] **W63.12 / master 20.03** Inject environment block. Evidence: terminal execution and child lifetime/exit receipt.

### Production release / services

- [ ] **W63.13 / master 31.01** Record model loading cold time. Evidence: fixed-SHA measured performance/soak/release evidence.
- [ ] **W63.14 / master 31.02** Record REAPSELF package loading time. Evidence: fixed-SHA measured performance/soak/release evidence.
- [ ] **W63.15 / master 31.03** Measure cold prefill TPS. Evidence: fixed-SHA measured performance/soak/release evidence.

## Batch 64 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **W64.01 / master 26.01** Select GGUF path. Evidence: loader validation and bounded load/real-model receipt.
- [ ] **W64.02 / master 26.02** Enumerate GGUF shards. Evidence: loader validation and bounded load/real-model receipt.
- [ ] **W64.03 / master 26.03** Select REAP package. Evidence: loader validation and bounded load/real-model receipt.

### Deep2 / native compute

- [ ] **W64.04 / master 09.01** Validate expert count and active-expert metadata. Evidence: router/expert comparison and device-specific runtime trace.
- [ ] **W64.05 / master 09.02** Compare router top-k indices. Evidence: router/expert comparison and device-specific runtime trace.
- [ ] **W64.06 / master 09.03** Verify expert weight quantization. Evidence: router/expert comparison and device-specific runtime trace.

### Beaconism / residency

- [ ] **W64.07 / master 13.01** Reset KV metadata on new request. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.
- [ ] **W64.08 / master 13.02** Reject overflow at max position. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.
- [ ] **W64.09 / master 13.03** Isolate concurrent session KV. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.

### Expanded IDE / tools

- [ ] **W64.10 / master 18.01** Validate tool schema. Evidence: authorized tool workflow and failure/cancellation receipt.
- [ ] **W64.11 / master 18.02** Check tool permission policy. Evidence: authorized tool workflow and failure/cancellation receipt.
- [ ] **W64.12 / master 18.03** Bind authorized model endpoint. Evidence: authorized tool workflow and failure/cancellation receipt.

### Production release / services

- [ ] **W64.13 / master 16.01** Bind loopback server lifecycle. Evidence: local API request/response, lifecycle, or stream test receipt.
- [ ] **W64.14 / master 16.02** Implement model listing. Evidence: local API request/response, lifecycle, or stream test receipt.
- [ ] **W64.15 / master 16.03** Validate completion request JSON. Evidence: local API request/response, lifecycle, or stream test receipt.

## Batch 65 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **W65.01 / master 24.01** Version ROM format. Evidence: ROM identity and source-independent execution receipt.
- [ ] **W65.02 / master 24.02** Bind source model SHA. Evidence: ROM identity and source-independent execution receipt.
- [ ] **W65.03 / master 24.03** Enumerate stored tensors. Evidence: ROM identity and source-independent execution receipt.

### Deep2 / native compute

- [ ] **W65.04 / master 07.01** Enumerate R9700 and RX7800XT physical adapters. Evidence: scalar-versus-Vulkan operator result and physical adapter identity.
- [ ] **W65.05 / master 07.02** Verify PCI and vendor identity. Evidence: scalar-versus-Vulkan operator result and physical adapter identity.
- [ ] **W65.06 / master 07.03** Validate Q4_K packed block geometry. Evidence: scalar-versus-Vulkan operator result and physical adapter identity.

### Beaconism / residency

- [ ] **W65.07 / master 27.01** Resolve original tensor by model SHA. Evidence: immutable backing, rollback and budget regression.
- [ ] **W65.08 / master 27.02** Validate patch type. Evidence: immutable backing, rollback and budget regression.
- [ ] **W65.09 / master 27.03** Validate patch range. Evidence: immutable backing, rollback and budget regression.

### Original architecture / runtime

- [ ] **W65.10 / master 29.01** Define config schema/version. Evidence: configuration/integrity regression.
- [ ] **W65.11 / master 29.02** Load persisted settings. Evidence: configuration/integrity regression.
- [ ] **W65.12 / master 29.03** Apply environment overrides. Evidence: configuration/integrity regression.

### Production release / services

- [ ] **W65.13 / master 17.01** Discover local provider endpoint. Evidence: Colibri provider discovery/request/stream/error evidence.
- [ ] **W65.14 / master 17.02** Validate model listing schema. Evidence: Colibri provider discovery/request/stream/error evidence.
- [ ] **W65.15 / master 17.03** Select provider model. Evidence: Colibri provider discovery/request/stream/error evidence.

## Batch 66 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **W66.01 / master 10.04** Verify initial range-code bytes. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.
- [ ] **W66.02 / master 10.05** Verify cumulative model lookup. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.
- [ ] **W66.03 / master 10.06** Verify bitstream termination. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.

### Deep2 / native compute

- [ ] **W66.04 / master 12.01** Choose deterministic scalar baseline. Evidence: deterministic CPU reference result.
- [ ] **W66.05 / master 12.02** Validate Q4_K unpacking. Evidence: deterministic CPU reference result.
- [ ] **W66.06 / master 12.03** Validate Q6_K unpacking. Evidence: deterministic CPU reference result.

### Beaconism / residency

- [ ] **W66.07 / master 03.04** Preserve pinned residency through eviction. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.
- [ ] **W66.08 / master 03.05** Bound prefetch queue and cancellation. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.
- [ ] **W66.09 / master 03.06** Drain shutdown futures before destruction. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.

### Original architecture / runtime

- [ ] **W66.10 / master 04.04** Check patch toggle and removal rollback. Evidence: active native use-site proof and actual architecture execution/launcher receipt.
- [ ] **W66.11 / master 04.05** Bound base-plus-patch-plus-staging memory. Evidence: active native use-site proof and actual architecture execution/launcher receipt.
- [ ] **W66.12 / master 04.06** Resolve real native backend entrypoints. Evidence: active native use-site proof and actual architecture execution/launcher receipt.

### Expanded IDE / tools

- [ ] **W66.13 / master 22.01** Capture fresh screen frame. Evidence: actual capture/vision inference and integration evidence.
- [ ] **W66.14 / master 22.02** Authenticate capture session. Evidence: actual capture/vision inference and integration evidence.
- [ ] **W66.15 / master 22.03** Enforce user action permissions. Evidence: actual capture/vision inference and integration evidence.

## Batch 67 — Primary (15 actions)

### Deep2 / native compute

- [ ] **W67.01 / master 15.01** Identify supported dense GPT model. Evidence: actual architecture model/run matrix and parity evidence.
- [ ] **W67.02 / master 15.02** Identify Llama/Qwen attention. Evidence: actual architecture model/run matrix and parity evidence.
- [ ] **W67.03 / master 15.03** Identify Nemotron hybrid blocks. Evidence: actual architecture model/run matrix and parity evidence.

### Beaconism / residency

- [ ] **W67.04 / master 11.04** Avoid duplicate tensor uploads. Evidence: per-device allocation/transfer trace and actual split inference evidence.
- [ ] **W67.05 / master 11.05** Bind KV buffers to owning device. Evidence: per-device allocation/transfer trace and actual split inference evidence.
- [ ] **W67.06 / master 11.06** Synchronize cross-device transfers. Evidence: per-device allocation/transfer trace and actual split inference evidence.

### Original architecture / runtime

- [ ] **W67.07 / master 25.04** Implement CPU/device register abstraction. Evidence: emulator state/operation and deterministic execution test.
- [ ] **W67.08 / master 25.05** Decode valid instructions. Evidence: emulator state/operation and deterministic execution test.
- [ ] **W67.09 / master 25.06** Trap invalid instructions. Evidence: emulator state/operation and deterministic execution test.

### Expanded IDE / tools

- [ ] **W67.10 / master 23.01** Locate canonical Sunshine implementation. Evidence: Sunshine engine lifecycle and workflow receipt.
- [ ] **W67.11 / master 23.02** Identify build target. Evidence: Sunshine engine lifecycle and workflow receipt.
- [ ] **W67.12 / master 23.03** Link native IDE command. Evidence: Sunshine engine lifecycle and workflow receipt.

### Production release / services

- [ ] **W67.13 / master 06.04** Check artifact length, checksum and mutation. Evidence: clean build/test/artifact verification receipt.
- [ ] **W67.14 / master 06.05** Preserve failed-job logs. Evidence: clean build/test/artifact verification receipt.
- [ ] **W67.15 / master 06.06** Generate CTest JUnit artifacts. Evidence: clean build/test/artifact verification receipt.

## Batch 68 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **W68.01 / master 01.04** Confirm DICTIONARY reference bounds. Evidence: codec/package regression + package-only execution evidence.
- [ ] **W68.02 / master 01.05** Confirm BITPACK and DELTA parity. Evidence: codec/package regression + package-only execution evidence.
- [ ] **W68.03 / master 01.06** Confirm RLE and LZ parity. Evidence: codec/package regression + package-only execution evidence.

### Beaconism / residency

- [ ] **W68.04 / master 13.04** Validate prefill-to-decode handoff. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.
- [ ] **W68.05 / master 13.05** Test per-token KV append. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.
- [ ] **W68.06 / master 13.06** Test attention over cached keys. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.

### Original architecture / runtime

- [ ] **W68.07 / master 14.04** Handle Harmony and plain templates. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.
- [ ] **W68.08 / master 14.05** Verify token-to-byte decode. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.
- [ ] **W68.09 / master 14.06** Handle split UTF-8 sequences. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.

### Expanded IDE / tools

- [ ] **W68.10 / master 21.01** Load HTTPS site. Evidence: browser navigation/DOM/lifecycle acceptance.
- [ ] **W68.11 / master 21.02** Handle certificate errors. Evidence: browser navigation/DOM/lifecycle acceptance.
- [ ] **W68.12 / master 21.03** Navigate forward/back. Evidence: browser navigation/DOM/lifecycle acceptance.

### Production release / services

- [ ] **W68.13 / master 30.04** Compile independent C++17 tests. Evidence: CI/build dependency/stub/package evidence.
- [ ] **W68.14 / master 30.05** Register complete CTest suite. Evidence: CI/build dependency/stub/package evidence.
- [ ] **W68.15 / master 30.06** Retain JUnit and failure logs. Evidence: CI/build dependency/stub/package evidence.

## Batch 69 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **W69.01 / master 26.04** Select REAPSELF package. Evidence: loader validation and bounded load/real-model receipt.
- [ ] **W69.02 / master 26.05** Select ROM image. Evidence: loader validation and bounded load/real-model receipt.
- [ ] **W69.03 / master 26.06** Validate container metadata. Evidence: loader validation and bounded load/real-model receipt.

### Deep2 / native compute

- [ ] **W69.04 / master 02.04** Verify Q4_K lm_head GEMV parity. Evidence: reference/native capture, first-divergence report, or sustained runtime receipt.
- [ ] **W69.05 / master 02.05** Verify Q6_K dequant/GEMV parity. Evidence: reference/native capture, first-divergence report, or sustained runtime receipt.
- [ ] **W69.06 / master 02.06** Verify MXFP4 router/expert parity. Evidence: reference/native capture, first-divergence report, or sustained runtime receipt.

### Original architecture / runtime

- [ ] **W69.07 / master 29.04** Apply CLI precedence. Evidence: configuration/integrity regression.
- [ ] **W69.08 / master 29.05** Reject invalid GPU selection. Evidence: configuration/integrity regression.
- [ ] **W69.09 / master 29.06** Validate model paths. Evidence: configuration/integrity regression.

### Expanded IDE / tools

- [ ] **W69.10 / master 28.01** Initialize native TTS backend. Evidence: TTS synthesis/output/cancellation evidence.
- [ ] **W69.11 / master 28.02** Enumerate installed voices. Evidence: TTS synthesis/output/cancellation evidence.
- [ ] **W69.12 / master 28.03** Select requested voice. Evidence: TTS synthesis/output/cancellation evidence.

### Production release / services

- [ ] **W69.13 / master 31.04** Measure warm prefill TPS. Evidence: fixed-SHA measured performance/soak/release evidence.
- [ ] **W69.14 / master 31.05** Measure sustained decode TPS. Evidence: fixed-SHA measured performance/soak/release evidence.
- [ ] **W69.15 / master 31.06** Record RAM/VRAM peak. Evidence: fixed-SHA measured performance/soak/release evidence.

## Batch 70 — Primary (15 actions)

### REAP / REAPSELF

- [ ] **W70.01 / master 24.04** Preserve reconstruction metadata. Evidence: ROM identity and source-independent execution receipt.
- [ ] **W70.02 / master 24.05** Validate physical offsets. Evidence: ROM identity and source-independent execution receipt.
- [ ] **W70.03 / master 24.06** Verify ROM manifest checksum. Evidence: ROM identity and source-independent execution receipt.

### Deep2 / native compute

- [ ] **W70.04 / master 08.04** Verify convolution padding boundaries. Evidence: SSM reference/state comparison and applicable physical GPU trace.
- [ ] **W70.05 / master 08.05** Verify recurrent scan state. Evidence: SSM reference/state comparison and applicable physical GPU trace.
- [ ] **W70.06 / master 08.06** Handle state reset on new request. Evidence: SSM reference/state comparison and applicable physical GPU trace.

### Beaconism / residency

- [ ] **W70.07 / master 27.04** Bound patch allocation. Evidence: immutable backing, rollback and budget regression.
- [ ] **W70.08 / master 27.05** Apply patch transactionally. Evidence: immutable backing, rollback and budget regression.
- [ ] **W70.09 / master 27.06** Rollback after read failure. Evidence: immutable backing, rollback and budget regression.

### Expanded IDE / tools

- [ ] **W70.10 / master 05.04** Recover UTF-8 and unsaved document sessions. Evidence: actual Win32 GUI/editor/tool workflow receipt.
- [ ] **W70.11 / master 05.05** Test canonical GUI launcher from clean checkout. Evidence: actual Win32 GUI/editor/tool workflow receipt.
- [ ] **W70.12 / master 05.06** Run Win32 terminal lifecycle smoke. Evidence: actual Win32 GUI/editor/tool workflow receipt.

### Production release / services

- [ ] **W70.13 / master 16.04** Validate chat template selection. Evidence: local API request/response, lifecycle, or stream test receipt.
- [ ] **W70.14 / master 16.05** Stream valid SSE events. Evidence: local API request/response, lifecycle, or stream test receipt.
- [ ] **W70.15 / master 16.06** Handle cancellation/disconnect. Evidence: local API request/response, lifecycle, or stream test receipt.

## Batch 71 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **W71.01 / master 10.07** Validate GPU block offsets. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.
- [ ] **W71.02 / master 10.08** Reject truncated block transfer. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.
- [ ] **W71.03 / master 10.09** Handle GPU decoder cancellation. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.

### Deep2 / native compute

- [ ] **W71.04 / master 09.04** Implement safe expert GEMV dispatch. Evidence: router/expert comparison and device-specific runtime trace.
- [ ] **W71.05 / master 09.05** Verify routing permutation. Evidence: router/expert comparison and device-specific runtime trace.
- [ ] **W71.06 / master 09.06** Implement bounded dispatch batching. Evidence: router/expert comparison and device-specific runtime trace.

### Beaconism / residency

- [ ] **W71.07 / master 03.07** Verify reentrant observer callbacks. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.
- [ ] **W71.08 / master 03.08** Account RAM alignment and mapped bytes. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.
- [ ] **W71.09 / master 03.09** Account external GPU reservations. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.

### Original architecture / runtime

- [ ] **W71.10 / master 04.07** Exclude archived linker stubs. Evidence: active native use-site proof and actual architecture execution/launcher receipt.
- [ ] **W71.11 / master 04.08** Validate model architecture metadata. Evidence: active native use-site proof and actual architecture execution/launcher receipt.
- [ ] **W71.12 / master 04.09** Connect canonical REAP ROM loader. Evidence: active native use-site proof and actual architecture execution/launcher receipt.

### Production release / services

- [ ] **W71.13 / master 17.04** Forward generation request. Evidence: Colibri provider discovery/request/stream/error evidence.
- [ ] **W71.14 / master 17.05** Receive streaming SSE. Evidence: Colibri provider discovery/request/stream/error evidence.
- [ ] **W71.15 / master 17.06** Handle empty chunks. Evidence: Colibri provider discovery/request/stream/error evidence.

## Batch 72 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **W72.01 / master 01.07** Prove range-entropy decoder exactness. Evidence: codec/package regression + package-only execution evidence.
- [ ] **W72.02 / master 01.08** Verify GPU Fenwick decoder against CPU on every record. Evidence: codec/package regression + package-only execution evidence.
- [ ] **W72.03 / master 01.09** Reject corrupt record before output publication. Evidence: codec/package regression + package-only execution evidence.

### Deep2 / native compute

- [ ] **W72.04 / master 07.04** Verify Q4_K block-wise dot products. Evidence: scalar-versus-Vulkan operator result and physical adapter identity.
- [ ] **W72.05 / master 07.05** Validate Q6_K scales and zero points. Evidence: scalar-versus-Vulkan operator result and physical adapter identity.
- [ ] **W72.06 / master 07.06** Compare Vulkan GEMV output to scalar CPU. Evidence: scalar-versus-Vulkan operator result and physical adapter identity.

### Beaconism / residency

- [ ] **W72.07 / master 11.07** Track command-buffer ownership. Evidence: per-device allocation/transfer trace and actual split inference evidence.
- [ ] **W72.08 / master 11.08** Test draft/target split. Evidence: per-device allocation/transfer trace and actual split inference evidence.
- [ ] **W72.09 / master 11.09** Test device-specific quarantine. Evidence: per-device allocation/transfer trace and actual split inference evidence.

### Original architecture / runtime

- [ ] **W72.10 / master 25.07** Validate resource bounds. Evidence: emulator state/operation and deterministic execution test.
- [ ] **W72.11 / master 25.08** Test deterministic execution. Evidence: emulator state/operation and deterministic execution test.
- [ ] **W72.12 / master 25.09** Expose step/run/pause API. Evidence: emulator state/operation and deterministic execution test.

### Expanded IDE / tools

- [ ] **W72.13 / master 19.04** Verify conditional breakpoint handling. Evidence: real debugger session and process/event trace.
- [ ] **W72.14 / master 19.05** Step over. Evidence: real debugger session and process/event trace.
- [ ] **W72.15 / master 19.06** Step into. Evidence: real debugger session and process/event trace.

## Batch 73 — Kicker (15 actions)

### Deep2 / native compute

- [ ] **W73.01 / master 12.04** Validate MXFP4 decoding. Evidence: deterministic CPU reference result.
- [ ] **W73.02 / master 12.05** Verify norm operations. Evidence: deterministic CPU reference result.
- [ ] **W73.03 / master 12.06** Verify attention score and softmax. Evidence: deterministic CPU reference result.

### Beaconism / residency

- [ ] **W73.04 / master 13.07** Test cache layout across GQA heads. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.
- [ ] **W73.05 / master 13.08** Handle cancellation cleanup. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.
- [ ] **W73.06 / master 13.09** Handle unload/reload cleanup. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.

### Original architecture / runtime

- [ ] **W73.07 / master 14.07** Reject invalid continuation bytes. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.
- [ ] **W73.08 / master 14.08** Handle cancellation mid-codepoint. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.
- [ ] **W73.09 / master 14.09** Apply EOS and stop sequences. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.

### Expanded IDE / tools

- [ ] **W73.10 / master 20.04** Write stdin reliably. Evidence: terminal execution and child lifetime/exit receipt.
- [ ] **W73.11 / master 20.05** Capture stdout. Evidence: terminal execution and child lifetime/exit receipt.
- [ ] **W73.12 / master 20.06** Capture stderr. Evidence: terminal execution and child lifetime/exit receipt.

### Production release / services

- [ ] **W73.13 / master 06.07** Build Win32 native Release cleanly. Evidence: clean build/test/artifact verification receipt.
- [ ] **W73.14 / master 06.08** Build Linux reference closure targets. Evidence: clean build/test/artifact verification receipt.
- [ ] **W73.15 / master 06.09** Detect unresolved symbols and no-op stubs. Evidence: clean build/test/artifact verification receipt.

## Batch 74 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **W74.01 / master 26.07** Validate tokenizer compatibility. Evidence: loader validation and bounded load/real-model receipt.
- [ ] **W74.02 / master 26.08** Determine architecture. Evidence: loader validation and bounded load/real-model receipt.
- [ ] **W74.03 / master 26.09** Choose CPU/Vulkan backend. Evidence: loader validation and bounded load/real-model receipt.

### Beaconism / residency

- [ ] **W74.04 / master 27.07** Reconstruct immutable base. Evidence: immutable backing, rollback and budget regression.
- [ ] **W74.05 / master 27.08** Avoid patch ordering drift. Evidence: immutable backing, rollback and budget regression.
- [ ] **W74.06 / master 27.09** Invalidate CPU cache. Evidence: immutable backing, rollback and budget regression.

### Original architecture / runtime

- [ ] **W74.07 / master 29.07** Validate server endpoints. Evidence: configuration/integrity regression.
- [ ] **W74.08 / master 29.08** Migrate old configuration. Evidence: configuration/integrity regression.
- [ ] **W74.09 / master 29.09** Inventory Carmilla cipher algorithm. Evidence: configuration/integrity regression.

### Expanded IDE / tools

- [ ] **W74.10 / master 18.04** Track per-agent conversation. Evidence: authorized tool workflow and failure/cancellation receipt.
- [ ] **W74.11 / master 18.05** Constrain tool recursion. Evidence: authorized tool workflow and failure/cancellation receipt.
- [ ] **W74.12 / master 18.06** Capture stdout/stderr separately. Evidence: authorized tool workflow and failure/cancellation receipt.

### Production release / services

- [ ] **W74.13 / master 30.07** Enumerate linked native symbols. Evidence: CI/build dependency/stub/package evidence.
- [ ] **W74.14 / master 30.08** Identify reachable no-op stubs. Evidence: CI/build dependency/stub/package evidence.
- [ ] **W74.15 / master 30.09** Replace production placeholders. Evidence: CI/build dependency/stub/package evidence.

## Batch 75 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **W75.01 / master 24.07** Reject corrupt ROM input. Evidence: ROM identity and source-independent execution receipt.
- [ ] **W75.02 / master 24.08** Support stream-only ROM loader. Evidence: ROM identity and source-independent execution receipt.
- [ ] **W75.03 / master 24.09** Map ROM architecture. Evidence: ROM identity and source-independent execution receipt.

### Deep2 / native compute

- [ ] **W75.04 / master 15.04** Identify GPT-OSS MoE. Evidence: actual architecture model/run matrix and parity evidence.
- [ ] **W75.05 / master 15.05** Identify SSM/Mamba topology. Evidence: actual architecture model/run matrix and parity evidence.
- [ ] **W75.06 / master 15.06** Validate tensor-name mapping. Evidence: actual architecture model/run matrix and parity evidence.

### Original architecture / runtime

- [ ] **W75.07 / master 04.10** Connect native emulator execution. Evidence: active native use-site proof and actual architecture execution/launcher receipt.
- [ ] **W75.08 / master 04.11** Verify MASM symbol ownership. Evidence: active native use-site proof and actual architecture execution/launcher receipt.
- [ ] **W75.09 / master 04.12** Connect GPU tensor consumption. Evidence: active native use-site proof and actual architecture execution/launcher receipt.

### Expanded IDE / tools

- [ ] **W75.10 / master 22.04** Reject stale screenshot. Evidence: actual capture/vision inference and integration evidence.
- [ ] **W75.11 / master 22.05** Preserve monitor geometry. Evidence: actual capture/vision inference and integration evidence.
- [ ] **W75.12 / master 22.06** Calibrate DPI scaling. Evidence: actual capture/vision inference and integration evidence.

### Production release / services

- [ ] **W75.13 / master 31.07** Record GPU submissions per token. Evidence: fixed-SHA measured performance/soak/release evidence.
- [ ] **W75.14 / master 31.08** Measure cache hit ratio. Evidence: fixed-SHA measured performance/soak/release evidence.
- [ ] **W75.15 / master 31.09** Measure reconstruction throughput. Evidence: fixed-SHA measured performance/soak/release evidence.

## Batch 76 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **W76.01 / master 10.10** Compare all entropy blocks to CPU. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.
- [ ] **W76.02 / master 10.11** Investigate historical 563/566 failures. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.
- [ ] **W76.03 / master 10.12** Prohibit silent CPU fallback in certified path. Evidence: byte comparison against CPU entropy oracle and decoder ABI/physical dispatch evidence.

### Deep2 / native compute

- [ ] **W76.04 / master 02.07** Complete SSM causal convolution. Evidence: reference/native capture, first-divergence report, or sustained runtime receipt.
- [ ] **W76.05 / master 02.08** Complete SSM recurrent update. Evidence: reference/native capture, first-divergence report, or sustained runtime receipt.
- [ ] **W76.06 / master 02.09** Complete gated attention parity. Evidence: reference/native capture, first-divergence report, or sustained runtime receipt.

### Beaconism / residency

- [ ] **W76.07 / master 03.10** Reject device-unsafe placement after quarantine. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.
- [ ] **W76.08 / master 03.11** Recover only drained device generations. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.
- [ ] **W76.09 / master 03.12** Track cross-GPU ownership and transfers. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.

### Expanded IDE / tools

- [ ] **W76.10 / master 23.04** Expose configuration surface. Evidence: Sunshine engine lifecycle and workflow receipt.
- [ ] **W76.11 / master 23.05** Start and stop engine safely. Evidence: Sunshine engine lifecycle and workflow receipt.
- [ ] **W76.12 / master 23.06** Validate capture/display pipeline. Evidence: Sunshine engine lifecycle and workflow receipt.

### Production release / services

- [ ] **W76.13 / master 16.07** Enforce concurrent request admission. Evidence: local API request/response, lifecycle, or stream test receipt.
- [ ] **W76.14 / master 16.08** Reject oversized payloads. Evidence: local API request/response, lifecycle, or stream test receipt.
- [ ] **W76.15 / master 16.09** Bound worker threads. Evidence: local API request/response, lifecycle, or stream test receipt.

## Batch 77 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **W77.01 / master 01.10** Bound transient scratch workspace. Evidence: codec/package regression + package-only execution evidence.
- [ ] **W77.02 / master 01.11** Enforce host-only Beaconism admission in memoryless mode. Evidence: codec/package regression + package-only execution evidence.
- [ ] **W77.03 / master 01.12** Release generation-qualified reservations on every exit. Evidence: codec/package regression + package-only execution evidence.

### Deep2 / native compute

- [ ] **W77.04 / master 08.07** Reject state dimension overflow. Evidence: SSM reference/state comparison and applicable physical GPU trace.
- [ ] **W77.05 / master 08.08** Support chunked prefill. Evidence: SSM reference/state comparison and applicable physical GPU trace.
- [ ] **W77.06 / master 08.09** Support token-by-token decode. Evidence: SSM reference/state comparison and applicable physical GPU trace.

### Beaconism / residency

- [ ] **W77.07 / master 11.10** Rebalance after device loss. Evidence: per-device allocation/transfer trace and actual split inference evidence.
- [ ] **W77.08 / master 11.11** Verify single-GPU fallback quality. Evidence: per-device allocation/transfer trace and actual split inference evidence.
- [ ] **W77.09 / master 11.12** Run concurrent agent decode. Evidence: per-device allocation/transfer trace and actual split inference evidence.

### Original architecture / runtime

- [ ] **W77.10 / master 25.10** Connect DAP debugger. Evidence: emulator state/operation and deterministic execution test.
- [ ] **W77.11 / master 25.11** Connect IDE view. Evidence: emulator state/operation and deterministic execution test.
- [ ] **W77.12 / master 25.12** Integrate ROM model loader. Evidence: emulator state/operation and deterministic execution test.

### Production release / services

- [ ] **W77.13 / master 17.07** Handle malformed JSON chunks. Evidence: Colibri provider discovery/request/stream/error evidence.
- [ ] **W77.14 / master 17.08** Cancel in-flight request. Evidence: Colibri provider discovery/request/stream/error evidence.
- [ ] **W77.15 / master 17.09** Reconnect after transport loss. Evidence: Colibri provider discovery/request/stream/error evidence.

## Batch 78 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **W78.01 / master 26.10** Request residency admission. Evidence: loader validation and bounded load/real-model receipt.
- [ ] **W78.02 / master 26.11** Report progress. Evidence: loader validation and bounded load/real-model receipt.
- [ ] **W78.03 / master 26.12** Support cancellation. Evidence: loader validation and bounded load/real-model receipt.

### Deep2 / native compute

- [ ] **W78.04 / master 09.07** Synchronize expert output reduction. Evidence: router/expert comparison and device-specific runtime trace.
- [ ] **W78.05 / master 09.08** Recover from injected device loss. Evidence: router/expert comparison and device-specific runtime trace.
- [ ] **W78.06 / master 09.09** Quarantine only failing GPU. Evidence: router/expert comparison and device-specific runtime trace.

### Beaconism / residency

- [ ] **W78.07 / master 13.10** Verify truncated-context policy. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.
- [ ] **W78.08 / master 13.11** Verify dual-GPU KV owner. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.
- [ ] **W78.09 / master 13.12** Test 100K-token metadata bounds. Evidence: session/KV lifecycle regression with cancellation and isolation evidence.

### Original architecture / runtime

- [ ] **W78.10 / master 14.10** Prevent duplicate streamed bytes. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.
- [ ] **W78.11 / master 14.11** Verify server/client stream agreement. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.
- [ ] **W78.12 / master 14.12** Compare reference token IDs. Evidence: tokenizer/UTF-8/streaming expected-versus-observed bytes.

### Expanded IDE / tools

- [ ] **W78.13 / master 21.04** Expose DOM title. Evidence: browser navigation/DOM/lifecycle acceptance.
- [ ] **W78.14 / master 21.05** Expose DOM body. Evidence: browser navigation/DOM/lifecycle acceptance.
- [ ] **W78.15 / master 21.06** Implement limited JS bridge. Evidence: browser navigation/DOM/lifecycle acceptance.

## Batch 79 — Kicker (15 actions)

### Deep2 / native compute

- [ ] **W79.01 / master 07.07** Bound shader dispatch dimensions. Evidence: scalar-versus-Vulkan operator result and physical adapter identity.
- [ ] **W79.02 / master 07.08** Reject zero-size dispatch. Evidence: scalar-versus-Vulkan operator result and physical adapter identity.
- [ ] **W79.03 / master 07.09** Test 5632-to-32000 lm_head geometry. Evidence: scalar-versus-Vulkan operator result and physical adapter identity.

### Beaconism / residency

- [ ] **W79.04 / master 27.10** Invalidate GPU residency. Evidence: immutable backing, rollback and budget regression.
- [ ] **W79.05 / master 27.11** Coordinate active requests. Evidence: immutable backing, rollback and budget regression.
- [ ] **W79.06 / master 27.12** Reject stale model identity. Evidence: immutable backing, rollback and budget regression.

### Original architecture / runtime

- [ ] **W79.07 / master 29.10** Verify nonce uniqueness. Evidence: configuration/integrity regression.
- [ ] **W79.08 / master 29.11** Verify key lifecycle. Evidence: configuration/integrity regression.
- [ ] **W79.09 / master 29.12** Reject tampered encrypted package. Evidence: configuration/integrity regression.

### Expanded IDE / tools

- [ ] **W79.10 / master 28.04** Normalize UTF-8 input. Evidence: TTS synthesis/output/cancellation evidence.
- [ ] **W79.11 / master 28.05** Handle punctuation and pauses. Evidence: TTS synthesis/output/cancellation evidence.
- [ ] **W79.12 / master 28.06** Stream synthesized samples. Evidence: TTS synthesis/output/cancellation evidence.

### Production release / services

- [ ] **W79.13 / master 06.10** Build independently reproducible package. Evidence: clean build/test/artifact verification receipt.
- [ ] **W79.14 / master 06.11** Inventory shipping binary dependencies. Evidence: clean build/test/artifact verification receipt.
- [ ] **W79.15 / master 06.12** Capture dual-GPU hardware receipts. Evidence: clean build/test/artifact verification receipt.

## Batch 80 — Kicker (15 actions)

### REAP / REAPSELF

- [ ] **W80.01 / master 24.10** Connect REAPSELF records. Evidence: ROM identity and source-independent execution receipt.
- [ ] **W80.02 / master 24.11** Connect Deep2 runtime. Evidence: ROM identity and source-independent execution receipt.
- [ ] **W80.03 / master 24.12** Support format migration. Evidence: ROM identity and source-independent execution receipt.

### Beaconism / residency

- [ ] **W80.04 / master 03.13** Prove no memoryless host-to-GPU spill. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.
- [ ] **W80.05 / master 03.14** Stress concurrent session acquire/release. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.
- [ ] **W80.06 / master 03.15** Certify live R9700/RX7800XT memory bounds. Evidence: residency invariant regression and applicable physical RAM/VRAM trace.

### Original architecture / runtime

- [ ] **W80.07 / master 04.13** Verify CPU/GPU architecture parity. Evidence: active native use-site proof and actual architecture execution/launcher receipt.
- [ ] **W80.08 / master 04.14** Test source-independent runtime reload. Evidence: active native use-site proof and actual architecture execution/launcher receipt.
- [ ] **W80.09 / master 04.15** Produce original architecture runtime certificate. Evidence: active native use-site proof and actual architecture execution/launcher receipt.

### Expanded IDE / tools

- [ ] **W80.10 / master 05.07** Run DAP launch/step/stop smoke. Evidence: actual Win32 GUI/editor/tool workflow receipt.
- [ ] **W80.11 / master 05.08** Verify browser HTTPS and DOM. Evidence: actual Win32 GUI/editor/tool workflow receipt.
- [ ] **W80.12 / master 05.09** Verify workspace indexing and file search. Evidence: actual Win32 GUI/editor/tool workflow receipt.

### Production release / services

- [ ] **W80.13 / master 30.10** Exclude archived reference objects. Evidence: CI/build dependency/stub/package evidence.
- [ ] **W80.14 / master 30.11** Inventory runtime dependencies. Evidence: CI/build dependency/stub/package evidence.
- [ ] **W80.15 / master 30.12** Build portable artifact. Evidence: CI/build dependency/stub/package evidence.
