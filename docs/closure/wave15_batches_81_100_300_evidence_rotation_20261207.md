# RawrXD Wave 15 — batches 81–100, ten primary + ten kicker × fifteen

**Pinned authoritative production branch SHA:** 631c887a45a5cea2b84642ab889479721eec280a
**Canonical master:** [31×15 = 465 distinct acceptance targets](./31_batch_465_target_ledger_20261207.md) (Git blob 99e590dd5852d1269edcd9bd0c8ca93d841eb7a5)
**Related execution rotations:** [B21–40](./follow_on_batches_21_40_300_acceptance_actions_20261207.md), [B41–60](./batches_41_60_300_execution_checks_20261207.md), [Wave 14 B61–80 in PR #188](https://github.com/ItsMehRAWRXD/RawrXD/pull/188).

**Scope:** 20 × 15 = **300 executable verification checkpoints**, each directly mapped to a distinct existing master target ID. This is **not 300 new unique unresolved capabilities**, **not an implementation receipt**, and **not a release certification**. The other **165 master IDs** are still mandatory. All checkboxes remain open. Work is prioritized from actual source and is complete only after a real merged implementation plus native/CPU/GPU/GUI evidence and exact-SHA certification, as appropriate.

**Branch safety:** Do not force-push the moving `codex/reap-production-closure` branch; review #197, #198, #191, #190, #193, #188, and #194 for overlaps against latest source before any merge. Existing `main` and closure histories have no common ancestor; shipping reconciliation remains a separate gate.

## First three of fifteen per principal ledger

| Ledger | First check | Second check | Third check |
|---|---|---|---|
| REAP / REAPSELF | 01.01 package-only reconstruction | 01.02 RAW/ZERO byte parity | 01.03 CONSTANT/REPEAT parity |
| Deep2 | 02.01 CPU prefill reference | 02.02 native prefill logits | 02.03 first divergent op |
| Beaconism | 03.01 generation-qualified admission | 03.02 stale/double release | 03.03 concurrent coalescing |
| Original architecture | 04.01 immutable backing | 04.02 transactional patches | 04.03 deterministic base replay |
| Expanded IDE | 05.01 failed save preservation | 05.02 tab recovery | 05.03 tab identities |
| Production release | 06.01 verify release scripts | 06.02 require source SHA | 06.03 bind receipt to source |

**3/15 means first implementation/verification priorities in each lane, not three accepted certifications.**

## Evidence state machine

`OPEN → SOURCE_COMMITTED → NATIVE_TEST_PASS → (GPU_PASS / REAL_GUI_PASS where required) → PRODUCT_PASS → RELEASE_AUTHORIZED`

- Every acceptance receipt must identify source SHA, exact model/package and executable hash, named test, raw output, and physical device/window evidence where relevant.
- An automatically queued CI check, drafted PR, mock fixture, successful merge, or checklist entry cannot be promoted to GPU, GUI or release PASS.
- The required Beaconism 48-point and 36-subsystem contracts remain authoritative.

## Batch 81 — Primary (15 acceptance checks)

### Deep2 / inference backend

- [ ] **W81.01 · master 02.01** Capture CPU reference prefill logits — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W81.02 · master 02.02** Capture native prefill logits — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W81.03 · master 02.03** Report first-divergent token/op — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W81.04 · master 03.01** Enforce generation-qualified admission/release — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W81.05 · master 03.02** Reject stale/double lease release — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W81.06 · master 03.03** Coalesce same-tensor concurrent acquisitions — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W81.07 · master 04.01** Use actual immutable file-backed tensor bytes — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W81.08 · master 04.02** Enforce transactional patch publication — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W81.09 · master 04.03** Reconstruct base before patch reapply — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W81.10 · master 05.01** Preserve dirty-state across failed save — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W81.11 · master 05.02** Restore active tab selection on load failure — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W81.12 · master 05.03** Validate all tab identity boundaries — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W81.13 · master 06.01** Parse-check release verification scripts — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W81.14 · master 06.02** Reject certification without source SHA — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W81.15 · master 06.03** Verify receipt-to-source identity — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 82 — Primary (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W82.01 · master 01.01** Prove package-only reconstruction with original GGUF absent — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W82.02 · master 01.02** Confirm RAW and ZERO codec byte parity — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W82.03 · master 01.03** Confirm CONSTANT and REPEAT codec byte parity — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Beaconism / residency

- [ ] **W82.04 · master 11.01** Record exact physical GPU identities — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W82.05 · master 27.01** Resolve original tensor by model SHA — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W82.06 · master 31.01** Record model loading cold time — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W82.07 · master 15.01** Identify supported dense GPT model — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W82.08 · master 25.01** Define supported emulated targets — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W82.09 · master 29.01** Define config schema/version — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W82.10 · master 18.01** Validate tool schema — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W82.11 · master 19.01** Launch debug adapter process — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W82.12 · master 20.01** Create native child process — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W82.13 · master 16.01** Bind loopback server lifecycle — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W82.14 · master 17.01** Discover local provider endpoint — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W82.15 · master 30.01** Record branch head SHA — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 83 — Primary (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W83.01 · master 10.01** Freeze CPU range-coder golden vectors — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W83.02 · master 24.01** Version ROM format — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W83.03 · master 26.01** Select GGUF path — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W83.04 · master 07.01** Enumerate R9700 and RX7800XT physical adapters — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W83.05 · master 08.01** Discover SSM architecture in model metadata — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W83.06 · master 09.01** Validate expert count and active-expert metadata — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Original architecture / launcher

- [ ] **W83.07 · master 15.02** Identify Llama/Qwen attention — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W83.08 · master 25.02** Load canonical emulator implementation — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W83.09 · master 29.02** Load persisted settings — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W83.10 · master 21.01** Load HTTPS site — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W83.11 · master 22.01** Capture fresh screen frame — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W83.12 · master 23.01** Locate canonical Sunshine implementation — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W83.13 · master 16.02** Implement model listing — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W83.14 · master 17.02** Validate model listing schema — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W83.15 · master 30.02** Deduplicate redundant CI triggers — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 84 — Primary (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W84.01 · master 10.02** Validate Fenwick update arithmetic — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W84.02 · master 24.02** Bind source model SHA — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W84.03 · master 26.02** Enumerate GGUF shards — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W84.04 · master 13.01** Reset KV metadata on new request — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W84.05 · master 14.01** Parse tokenizer metadata safely — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W84.06 · master 07.02** Verify PCI and vendor identity — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W84.07 · master 11.02** Assign layers by available VRAM — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W84.08 · master 27.02** Validate patch type — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W84.09 · master 31.02** Record REAPSELF package loading time — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Expanded IDE / tools

- [ ] **W84.10 · master 28.01** Initialize native TTS backend — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W84.11 · master 18.02** Check tool permission policy — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W84.12 · master 19.02** Attach when advertised — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W84.13 · master 16.03** Validate completion request JSON — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W84.14 · master 17.03** Select provider model — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W84.15 · master 30.03** Compile clean Win32 Release — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 85 — Primary (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W85.01 · master 10.03** Match Fenwick rescale threshold — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W85.02 · master 24.03** Enumerate stored tensors — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W85.03 · master 26.03** Select REAP package — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W85.04 · master 08.02** Map input projection tensor shapes — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W85.05 · master 09.02** Compare router top-k indices — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W85.06 · master 13.02** Reject overflow at max position — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W85.07 · master 11.03** Enforce per-device residency limits — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W85.08 · master 27.03** Validate patch range — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W85.09 · master 31.03** Measure cold prefill TPS — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W85.10 · master 15.03** Identify Nemotron hybrid blocks — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W85.11 · master 25.03** Implement memory address model — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W85.12 · master 29.03** Apply environment overrides — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Production release / services

- [ ] **W85.13 · master 06.04** Check artifact length, checksum and mutation — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W85.14 · master 16.04** Validate chat template selection — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W85.15 · master 17.04** Forward generation request — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 86 — Primary (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W86.01 · master 01.04** Confirm DICTIONARY reference bounds — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W86.02 · master 10.04** Verify initial range-code bytes — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W86.03 · master 24.04** Preserve reconstruction metadata — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W86.04 · master 14.02** Validate vocabulary size — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W86.05 · master 07.03** Validate Q4_K packed block geometry — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W86.06 · master 08.03** Implement depthwise causal conv1d — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W86.07 · master 03.04** Preserve pinned residency through eviction — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W86.08 · master 11.04** Avoid duplicate tensor uploads — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W86.09 · master 27.04** Bound patch allocation — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W86.10 · master 04.04** Check patch toggle and removal rollback — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W86.11 · master 15.04** Identify GPT-OSS MoE — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W86.12 · master 25.04** Implement CPU/device register abstraction — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W86.13 · master 20.02** Apply requested cwd — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W86.14 · master 21.02** Handle certificate errors — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W86.15 · master 22.02** Authenticate capture session — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

## Batch 87 — Primary (15 acceptance checks)

### Deep2 / inference backend

- [ ] **W87.01 · master 09.03** Verify expert weight quantization — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W87.02 · master 13.03** Isolate concurrent session KV — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W87.03 · master 14.03** Preserve architecture special tokens — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W87.04 · master 31.04** Measure warm prefill TPS — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W87.05 · master 03.05** Bound prefetch queue and cancellation — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W87.06 · master 11.05** Bind KV buffers to owning device — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W87.07 · master 29.04** Apply CLI precedence — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W87.08 · master 04.05** Bound base-plus-patch-plus-staging memory — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W87.09 · master 15.05** Identify SSM/Mamba topology — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W87.10 · master 23.02** Identify build target — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W87.11 · master 28.02** Enumerate installed voices — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W87.12 · master 18.03** Bind authorized model endpoint — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W87.13 · master 30.04** Compile independent C++17 tests — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W87.14 · master 06.05** Preserve failed-job logs — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W87.15 · master 16.05** Stream valid SSE events — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 88 — Primary (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W88.01 · master 26.04** Select REAPSELF package — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W88.02 · master 01.05** Confirm BITPACK and DELTA parity — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W88.03 · master 10.05** Verify cumulative model lookup — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Beaconism / residency

- [ ] **W88.04 · master 27.05** Apply patch transactionally — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W88.05 · master 31.05** Measure sustained decode TPS — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W88.06 · master 03.06** Drain shutdown futures before destruction — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W88.07 · master 25.05** Decode valid instructions — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W88.08 · master 29.05** Reject invalid GPU selection — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W88.09 · master 04.06** Resolve real native backend entrypoints — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W88.10 · master 19.03** Set and clear breakpoints — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W88.11 · master 20.03** Inject environment block — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W88.12 · master 21.03** Navigate forward/back — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W88.13 · master 17.05** Receive streaming SSE — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W88.14 · master 30.05** Register complete CTest suite — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W88.15 · master 06.06** Generate CTest JUnit artifacts — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 89 — Primary (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W89.01 · master 24.05** Validate physical offsets — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W89.02 · master 26.05** Select ROM image — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W89.03 · master 01.06** Confirm RLE and LZ parity — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W89.04 · master 02.04** Verify Q4_K lm_head GEMV parity — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W89.05 · master 07.04** Verify Q4_K block-wise dot products — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W89.06 · master 08.04** Verify convolution padding boundaries — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Original architecture / launcher

- [ ] **W89.07 · master 15.06** Validate tensor-name mapping — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W89.08 · master 25.06** Trap invalid instructions — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W89.09 · master 29.06** Validate model paths — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W89.10 · master 22.03** Enforce user action permissions — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W89.11 · master 23.03** Link native IDE command — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W89.12 · master 28.03** Select requested voice — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W89.13 · master 16.06** Handle cancellation/disconnect — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W89.14 · master 17.06** Handle empty chunks — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W89.15 · master 30.06** Retain JUnit and failure logs — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 90 — Primary (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W90.01 · master 10.06** Verify bitstream termination — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W90.02 · master 24.06** Verify ROM manifest checksum — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W90.03 · master 26.06** Validate container metadata — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W90.04 · master 09.04** Implement safe expert GEMV dispatch — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W90.05 · master 13.04** Validate prefill-to-decode handoff — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W90.06 · master 14.04** Handle Harmony and plain templates — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W90.07 · master 11.06** Synchronize cross-device transfers — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W90.08 · master 27.06** Rollback after read failure — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W90.09 · master 31.06** Record RAM/VRAM peak — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Expanded IDE / tools

- [ ] **W90.10 · master 05.04** Recover UTF-8 and unsaved document sessions — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W90.11 · master 18.04** Track per-agent conversation — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W90.12 · master 19.04** Verify conditional breakpoint handling — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W90.13 · master 06.07** Build Win32 native Release cleanly — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W90.14 · master 16.07** Enforce concurrent request admission — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W90.15 · master 17.07** Handle malformed JSON chunks — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 91 — Kicker (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W91.01 · master 01.07** Prove range-entropy decoder exactness — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W91.02 · master 10.07** Validate GPU block offsets — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W91.03 · master 24.07** Reject corrupt ROM input — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W91.04 · master 02.05** Verify Q6_K dequant/GEMV parity — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W91.05 · master 07.05** Validate Q6_K scales and zero points — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W91.06 · master 08.05** Verify recurrent scan state — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W91.07 · master 03.07** Verify reentrant observer callbacks — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W91.08 · master 11.07** Track command-buffer ownership — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W91.09 · master 27.07** Reconstruct immutable base — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W91.10 · master 04.07** Exclude archived linker stubs — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W91.11 · master 15.07** Validate head count and GQA factors — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W91.12 · master 25.07** Validate resource bounds — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Production release / services

- [ ] **W91.13 · master 30.07** Enumerate linked native symbols — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W91.14 · master 06.08** Build Linux reference closure targets — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W91.15 · master 16.08** Reject oversized payloads — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 92 — Kicker (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W92.01 · master 26.07** Validate tokenizer compatibility — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W92.02 · master 01.08** Verify GPU Fenwick decoder against CPU on every record — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W92.03 · master 10.08** Reject truncated block transfer — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W92.04 · master 09.05** Verify routing permutation — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W92.05 · master 13.05** Test per-token KV append — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W92.06 · master 14.05** Verify token-to-byte decode — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W92.07 · master 31.07** Record GPU submissions per token — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W92.08 · master 03.08** Account RAM alignment and mapped bytes — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W92.09 · master 11.08** Test draft/target split — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W92.10 · master 29.07** Validate server endpoints — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W92.11 · master 04.08** Validate model architecture metadata — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W92.12 · master 15.08** Validate layer index bounds — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W92.13 · master 20.04** Write stdin reliably — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W92.14 · master 21.04** Expose DOM title — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W92.15 · master 22.04** Reject stale screenshot — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

## Batch 93 — Kicker (15 acceptance checks)

### Deep2 / inference backend

- [ ] **W93.01 · master 02.06** Verify MXFP4 router/expert parity — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W93.02 · master 07.06** Compare Vulkan GEMV output to scalar CPU — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W93.03 · master 08.06** Handle state reset on new request — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W93.04 · master 27.08** Avoid patch ordering drift — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W93.05 · master 31.08** Measure cache hit ratio — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W93.06 · master 03.09** Account external GPU reservations — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W93.07 · master 25.08** Test deterministic execution — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W93.08 · master 29.08** Migrate old configuration — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W93.09 · master 04.09** Connect canonical REAP ROM loader — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W93.10 · master 23.04** Expose configuration surface — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W93.11 · master 28.04** Normalize UTF-8 input — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W93.12 · master 05.05** Test canonical GUI launcher from clean checkout — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W93.13 · master 17.08** Cancel in-flight request — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W93.14 · master 30.08** Identify reachable no-op stubs — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W93.15 · master 06.09** Detect unresolved symbols and no-op stubs — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 94 — Kicker (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W94.01 · master 24.08** Support stream-only ROM loader — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W94.02 · master 26.08** Determine architecture — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W94.03 · master 01.09** Reject corrupt record before output publication — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Beaconism / residency

- [ ] **W94.04 · master 11.09** Test device-specific quarantine — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W94.05 · master 27.09** Invalidate CPU cache — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W94.06 · master 31.09** Measure reconstruction throughput — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W94.07 · master 15.09** Validate FFN dimensions — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W94.08 · master 25.09** Expose step/run/pause API — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W94.09 · master 29.09** Inventory Carmilla cipher algorithm — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W94.10 · master 18.05** Constrain tool recursion — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W94.11 · master 19.05** Step over — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W94.12 · master 20.05** Capture stdout — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W94.13 · master 16.09** Bound worker threads — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W94.14 · master 17.09** Reconnect after transport loss — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W94.15 · master 30.09** Replace production placeholders — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 95 — Kicker (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W95.01 · master 10.09** Handle GPU decoder cancellation — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W95.02 · master 24.09** Map ROM architecture — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W95.03 · master 26.09** Choose CPU/Vulkan backend — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W95.04 · master 09.06** Implement bounded dispatch batching — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W95.05 · master 13.06** Test attention over cached keys — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W95.06 · master 14.06** Handle split UTF-8 sequences — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Original architecture / launcher

- [ ] **W95.07 · master 04.10** Connect native emulator execution — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W95.08 · master 15.10** Reject unsupported metadata explicitly — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W95.09 · master 25.10** Connect DAP debugger — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W95.10 · master 21.05** Expose DOM body — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W95.11 · master 22.05** Preserve monitor geometry — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W95.12 · master 23.05** Start and stop engine safely — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W95.13 · master 06.10** Build independently reproducible package — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W95.14 · master 16.10** Provide model load/unload feedback — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W95.15 · master 17.10** Enforce timeout — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 96 — Kicker (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W96.01 · master 01.10** Bound transient scratch workspace — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W96.02 · master 10.10** Compare all entropy blocks to CPU — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W96.03 · master 24.10** Connect REAPSELF records — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W96.04 · master 02.07** Complete SSM causal convolution — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W96.05 · master 07.07** Bound shader dispatch dimensions — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W96.06 · master 08.07** Reject state dimension overflow — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W96.07 · master 03.10** Reject device-unsafe placement after quarantine — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W96.08 · master 11.10** Rebalance after device loss — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W96.09 · master 27.10** Invalidate GPU residency — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Expanded IDE / tools

- [ ] **W96.10 · master 28.05** Handle punctuation and pauses — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W96.11 · master 05.06** Run Win32 terminal lifecycle smoke — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W96.12 · master 18.06** Capture stdout/stderr separately — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W96.13 · master 30.10** Exclude archived reference objects — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W96.14 · master 06.11** Inventory shipping binary dependencies — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W96.15 · master 16.11** Enforce authentication on exposed ports — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 97 — Kicker (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W97.01 · master 26.10** Request residency admission — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W97.02 · master 01.11** Enforce host-only Beaconism admission in memoryless mode — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W97.03 · master 10.11** Investigate historical 563/566 failures — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W97.04 · master 09.07** Synchronize expert output reduction — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W97.05 · master 13.07** Test cache layout across GQA heads — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W97.06 · master 14.07** Reject invalid continuation bytes — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W97.07 · master 31.10** Run R9700-only endurance — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W97.08 · master 03.11** Recover only drained device generations — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W97.09 · master 11.11** Verify single-GPU fallback quality — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W97.10 · master 29.10** Verify nonce uniqueness — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W97.11 · master 04.11** Verify MASM symbol ownership — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W97.12 · master 15.11** Load known reference prompts — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Production release / services

- [ ] **W97.13 · master 17.11** Prevent duplicate emitted tokens — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W97.14 · master 30.11** Inventory runtime dependencies — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W97.15 · master 06.12** Capture dual-GPU hardware receipts — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 98 — Kicker (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W98.01 · master 24.11** Connect Deep2 runtime — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W98.02 · master 26.11** Report progress — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W98.03 · master 01.12** Release generation-qualified reservations on every exit — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Deep2 / inference backend

- [ ] **W98.04 · master 02.08** Complete SSM recurrent update — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W98.05 · master 07.08** Reject zero-size dispatch — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W98.06 · master 08.08** Support chunked prefill — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W98.07 · master 27.11** Coordinate active requests — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W98.08 · master 31.11** Run RX7800XT-only endurance — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W98.09 · master 03.12** Track cross-GPU ownership and transfers — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W98.10 · master 25.11** Connect IDE view — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W98.11 · master 29.11** Verify key lifecycle — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W98.12 · master 04.12** Connect GPU tensor consumption — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W98.13 · master 19.06** Step into — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W98.14 · master 20.06** Capture stderr — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W98.15 · master 21.06** Implement limited JS bridge — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

## Batch 99 — Kicker (15 acceptance checks)

### Deep2 / inference backend

- [ ] **W99.01 · master 09.08** Recover from injected device loss — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W99.02 · master 13.08** Handle cancellation cleanup — *evidence*: matched reference/native logits, model SHA and first divergent op evidence
- [ ] **W99.03 · master 14.08** Handle cancellation mid-codepoint — *evidence*: matched reference/native logits, model SHA and first divergent op evidence

### Beaconism / residency

- [ ] **W99.04 · master 11.12** Run concurrent agent decode — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W99.05 · master 27.12** Reject stale model identity — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W99.06 · master 31.12** Run dual-GPU endurance — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W99.07 · master 15.12** Compare CPU logits — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W99.08 · master 25.12** Integrate ROM model loader — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W99.09 · master 29.12** Reject tampered encrypted package — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W99.10 · master 22.06** Calibrate DPI scaling — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W99.11 · master 23.06** Validate capture/display pipeline — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W99.12 · master 28.06** Stream synthesized samples — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W99.13 · master 16.12** Validate tool-call responses — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W99.14 · master 17.12** Expose provider health to UI — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W99.15 · master 30.12** Build portable artifact — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Batch 100 — Kicker (15 acceptance checks)

### REAP / REAPSELF

- [ ] **W100.01 · master 10.12** Prohibit silent CPU fallback in certified path — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W100.02 · master 24.12** Support format migration — *evidence*: byte-exact package, independent oracle and package-only native inference receipt
- [ ] **W100.03 · master 26.12** Support cancellation — *evidence*: byte-exact package, independent oracle and package-only native inference receipt

### Beaconism / residency

- [ ] **W100.04 · master 03.13** Prove no memoryless host-to-GPU spill — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W100.05 · master 11.13** Measure dual-GPU throughput — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace
- [ ] **W100.06 · master 27.13** Exercise concurrent patch attempts — *evidence*: generation-qualified native lease test, RAM/VRAM accounting and GPU fence trace

### Original architecture / launcher

- [ ] **W100.07 · master 04.13** Verify CPU/GPU architecture parity — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W100.08 · master 15.13** Compare Vulkan logits — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt
- [ ] **W100.09 · master 25.13** Handle unsupported target explicitly — *evidence*: real architecture/native runtime, original launcher and exact PE/process receipt

### Expanded IDE / tools

- [ ] **W100.10 · master 05.07** Run DAP launch/step/stop smoke — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W100.11 · master 18.07** Return exact process exit code — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity
- [ ] **W100.12 · master 19.07** Step out — *evidence*: actual IDE/editor/agent/debugger/tool session with process and binary identity

### Production release / services

- [ ] **W100.13 · master 06.13** Perform clean-machine installer smoke — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W100.14 · master 16.13** Handle request timeouts — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate
- [ ] **W100.15 · master 17.13** Integrate agent execution — *evidence*: clean build, CI raw log, artifact hashes and source-bound release gate

## Closure requirements after Wave 15

- Merge/reconcile all still-unique native source changes; carry forward newer commits rather than replacing current source paths.
- Complete REAPSELF entropy GPU byte parity and source-independent package-only inference; do not advertise unsupported compression/restoration guarantees.
- Complete Deep2 SSM conv1d/recurrent updates and stable MoE, GQA and gated attention parity without fallback, then run R9700 and RX 7800 XT loads.
- Prove Beaconism generation-qualified leases, shutdown, physical ownership, memoryless output and all 48 separate obligations.
- Launch the real original `STARTUP.ps1` Win32 GUI, observe child PE and window, edit/build/debug, and verify clean shutdown.
- Validate every service/IDE/backend and security/distribution requirement in the 36-subsystem exit matrix.
- Require one frozen source SHA, test artifacts and installer hashes before any production release. `PROMOTE=0` until acceptance.
