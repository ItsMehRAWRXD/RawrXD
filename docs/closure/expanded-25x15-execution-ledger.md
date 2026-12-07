# RawrXD — 25 × 15 additional closure batches (375 evidence-bound work items)

Status: **PLANNED / NOT CERTIFIED**. This is an execution ledger, not a source-completion claim.

Source: user-supplied `Pasted text(20261207-070423).txt`, 36-subsystem completion audit, December 7, 2026.
Parent ledger: [Issue #146](https://github.com/ItsMehRAWRXD/RawrXD/issues/146) — original 90 acceptance items remain separately open.

## Scope and completion contract

- **25 batches × 15 acceptance targets = 375 additional distinct tracker IDs.** These are in addition to the prior 90-item implementation program; they do not magically certify it.
- The six ledgers rotate 2–3 goals per batch (3×6 = 18, so exactly three in each of six ledgers cannot fit into a 15-item batch). Across 25 batches the allocation is balanced.
- **Every checkbox remains open** until a source implementation is integrated, appropriate tests pass, runtime/hardware results are captured where applicable, and an evidence receipt records the exact source commit.
- Do not convert queued or skipped CI into PASS. AMD R9700, RX 7800 XT, GPU entropy parity, native MoE, SSM conv1d, and actual Windows GUI launch require hardware/runner acceptance.
- Fastest route: unblock Deep2 operation-by-operation parity → Vulkan kernels → REAPSELF GPU entropy → Beaconism concurrency → IDE launcher E2E → stub elimination → release certification.

## Batch index

| Batch | Targets | Status |
|:--|--:|:--|
| X01 | 15 | 0/15 certified |
| X02 | 15 | 0/15 certified |
| X03 | 15 | 0/15 certified |
| X04 | 15 | 0/15 certified |
| X05 | 15 | 0/15 certified |
| X06 | 15 | 0/15 certified |
| X07 | 15 | 0/15 certified |
| X08 | 15 | 0/15 certified |
| X09 | 15 | 0/15 certified |
| X10 | 15 | 0/15 certified |
| X11 | 15 | 0/15 certified |
| X12 | 15 | 0/15 certified |
| X13 | 15 | 0/15 certified |
| X14 | 15 | 0/15 certified |
| X15 | 15 | 0/15 certified |
| X16 | 15 | 0/15 certified |
| X17 | 15 | 0/15 certified |
| X18 | 15 | 0/15 certified |
| X19 | 15 | 0/15 certified |
| X20 | 15 | 0/15 certified |
| X21 | 15 | 0/15 certified |
| X22 | 15 | 0/15 certified |
| X23 | 15 | 0/15 certified |
| X24 | 15 | 0/15 certified |
| X25 | 15 | 0/15 certified |

## Acceptance work items

### X01 — 15 evidence-gated targets

- [ ] **X01-01 · REAPSELF & REAP** — Strict package header. *(audit §3.1; certification receipt required)*
- [ ] **X01-02 · REAPSELF & REAP** — Version compatibility. *(audit §3.2; certification receipt required)*
- [ ] **X01-03 · REAPSELF & REAP** — Directory bounds. *(audit §3.3; certification receipt required)*
- [ ] **X01-04 · Deep2 inference** — Model load/unload lifecycle. *(audit §4.1; certification receipt required)*
- [ ] **X01-05 · Deep2 inference** — Request-scoped contexts. *(audit §4.2; certification receipt required)*
- [ ] **X01-06 · Deep2 inference** — Cancellation. *(audit §4.3; certification receipt required)*
- [ ] **X01-07 · Beaconism residency** — Residency admission is generation/epoch qualified everywhere. *(audit §1.1; certification receipt required)*
- [ ] **X01-08 · Beaconism residency** — Temporary-host allocation and retirement use matching generations. *(audit §1.2; certification receipt required)*
- [ ] **X01-09 · Beaconism residency** — Stale lease release cannot affect a replacement allocation. *(audit §1.3; certification receipt required)*
- [ ] **X01-10 · Original architecture & backends** — Device enumeration. *(audit §5.1; certification receipt required)*
- [ ] **X01-11 · Original architecture & backends** — Exact adapter identity. *(audit §5.2; certification receipt required)*
- [ ] **X01-12 · Expanded IDE & launcher** — canonical CMD; *(audit §27.1; certification receipt required)*
- [ ] **X01-13 · Expanded IDE & launcher** — canonical PowerShell; *(audit §27.2; certification receipt required)*
- [ ] **X01-14 · Production release** — clean checkout. *(audit §36.1; certification receipt required)*
- [ ] **X01-15 · Production release** — Windows x64 Release build. *(audit §36.2; certification receipt required)*

### X02 — 15 evidence-gated targets

- [ ] **X02-01 · REAPSELF & REAP** — Block-offset validation. *(audit §3.4; certification receipt required)*
- [ ] **X02-02 · REAPSELF & REAP** — Block-size validation. *(audit §3.5; certification receipt required)*
- [ ] **X02-03 · REAPSELF & REAP** — Zero-length rejection. *(audit §3.6; certification receipt required)*
- [ ] **X02-04 · Deep2 inference** — DecodeState reset. *(audit §4.4; certification receipt required)*
- [ ] **X02-05 · Deep2 inference** — KV metadata reset. *(audit §4.5; certification receipt required)*
- [ ] **X02-06 · Deep2 inference** — Invalid decode-start rejection. *(audit §4.6; certification receipt required)*
- [ ] **X02-07 · Beaconism residency** — Pinned tensors cannot be evicted. *(audit §1.4; certification receipt required)*
- [ ] **X02-08 · Beaconism residency** — Shared/coalesced residency has correct refcounts. *(audit §1.5; certification receipt required)*
- [ ] **X02-09 · Original architecture & backends** — Zero PCI-ID rejection. *(audit §5.3; certification receipt required)*
- [ ] **X02-10 · Original architecture & backends** — R9700 selection. *(audit §5.4; certification receipt required)*
- [ ] **X02-11 · Expanded IDE & launcher** — native-first binary discovery; *(audit §27.3; certification receipt required)*
- [ ] **X02-12 · Expanded IDE & launcher** — MSVC layout; *(audit §27.4; certification receipt required)*
- [ ] **X02-13 · Production release** — zero unresolved production symbols. *(audit §36.3; certification receipt required)*
- [ ] **X02-14 · Production release** — dependency inventory. *(audit §36.4; certification receipt required)*
- [ ] **X02-15 · Production release** — complete CTest. *(audit §36.5; certification receipt required)*

### X03 — 15 evidence-gated targets

- [ ] **X03-01 · REAPSELF & REAP** — Null-source rejection. *(audit §3.7; certification receipt required)*
- [ ] **X03-02 · REAPSELF & REAP** — Logical-offset overflow rejection. *(audit §3.8; certification receipt required)*
- [ ] **X03-03 · REAPSELF & REAP** — Per-block checksum. *(audit §3.9; certification receipt required)*
- [ ] **X03-04 · Deep2 inference** — Position overflow protection. *(audit §4.7; certification receipt required)*
- [ ] **X03-05 · Deep2 inference** — Multi-position decode. *(audit §4.8; certification receipt required)*
- [ ] **X03-06 · Beaconism residency** — Concurrent acquisitions of one tensor coalesce correctly. *(audit §1.6; certification receipt required)*
- [ ] **X03-07 · Beaconism residency** — Async prefetch has bounded outstanding work. *(audit §1.7; certification receipt required)*
- [ ] **X03-08 · Original architecture & backends** — RX 7800 XT selection. *(audit §5.5; certification receipt required)*
- [ ] **X03-09 · Original architecture & backends** — Buffer allocation. *(audit §5.6; certification receipt required)*
- [ ] **X03-10 · Expanded IDE & launcher** — Clang layout; *(audit §27.5; certification receipt required)*
- [ ] **X03-11 · Expanded IDE & launcher** — historical layout; *(audit §27.6; certification receipt required)*
- [ ] **X03-12 · Expanded IDE & launcher** — explicit `BuildDir` isolation; *(audit §27.7; certification receipt required)*
- [ ] **X03-13 · Production release** — REAPSELF package tests. *(audit §36.6; certification receipt required)*
- [ ] **X03-14 · Production release** — CPU reference inference. *(audit §36.7; certification receipt required)*
- [ ] **X03-15 · Production release** — R9700 inference. *(audit §36.8; certification receipt required)*

### X04 — 15 evidence-gated targets

- [ ] **X04-01 · REAPSELF & REAP** — RAW validation. *(audit §3.10; certification receipt required)*
- [ ] **X04-02 · REAPSELF & REAP** — ZERO validation. *(audit §3.11; certification receipt required)*
- [ ] **X04-03 · Deep2 inference** — UTF-8 streaming accumulator. *(audit §4.9; certification receipt required)*
- [ ] **X04-04 · Deep2 inference** — Invalid UTF-8 handling. *(audit §4.10; certification receipt required)*
- [ ] **X04-05 · Beaconism residency** — Shutdown cancels/drains all prefetch/acquisition futures. *(audit §1.8; certification receipt required)*
- [ ] **X04-06 · Beaconism residency** — Destruction cannot race outstanding callbacks. *(audit §1.9; certification receipt required)*
- [ ] **X04-07 · Original architecture & backends** — Descriptor lifetime. *(audit §5.7; certification receipt required)*
- [ ] **X04-08 · Original architecture & backends** — Command-buffer lifetime. *(audit §5.8; certification receipt required)*
- [ ] **X04-09 · Original architecture & backends** — Fence/timeline handling. *(audit §5.9; certification receipt required)*
- [ ] **X04-10 · Expanded IDE & launcher** — IDE/CLI separation; *(audit §27.8; certification receipt required)*
- [ ] **X04-11 · Expanded IDE & launcher** — correct arguments; *(audit §27.9; certification receipt required)*
- [ ] **X04-12 · Expanded IDE & launcher** — exit-code propagation; *(audit §27.10; certification receipt required)*
- [ ] **X04-13 · Production release** — RX 7800 XT inference. *(audit §36.9; certification receipt required)*
- [ ] **X04-14 · Production release** — dual-GPU inference. *(audit §36.10; certification receipt required)*
- [ ] **X04-15 · Production release** — R19 parity. *(audit §36.11; certification receipt required)*

### X05 — 15 evidence-gated targets

- [ ] **X05-01 · REAPSELF & REAP** — CONSTANT validation. *(audit §3.12; certification receipt required)*
- [ ] **X05-02 · REAPSELF & REAP** — REPEAT validation. *(audit §3.13; certification receipt required)*
- [ ] **X05-03 · Deep2 inference** — Tokenizer correctness. *(audit §4.11; certification receipt required)*
- [ ] **X05-04 · Deep2 inference** — Embedding parity. *(audit §4.12; certification receipt required)*
- [ ] **X05-05 · Beaconism residency** — Lock ordering is documented/tested and deadlock-free. *(audit §1.10; certification receipt required)*
- [ ] **X05-06 · Beaconism residency** — Observer callbacks can safely re-enter. *(audit §1.11; certification receipt required)*
- [ ] **X05-07 · Beaconism residency** — RAM accounting includes mapped/alignment overhead. *(audit §1.12; certification receipt required)*
- [ ] **X05-08 · Original architecture & backends** — Upload/download. *(audit §5.10; certification receipt required)*
- [ ] **X05-09 · Original architecture & backends** — Persistent tensor residency. *(audit §5.11; certification receipt required)*
- [ ] **X05-10 · Original architecture & backends** — Q4_K GEMV. *(audit §5.12; certification receipt required)*
- [ ] **X05-11 · Expanded IDE & launcher** — missing-binary failure; *(audit §27.11; certification receipt required)*
- [ ] **X05-12 · Expanded IDE & launcher** — paths containing spaces; *(audit §27.12; certification receipt required)*
- [ ] **X05-13 · Expanded IDE & launcher** — fresh Windows checkout; *(audit §27.13; certification receipt required)*
- [ ] **X05-14 · Production release** — R20 sustained parity. *(audit §36.12; certification receipt required)*
- [ ] **X05-15 · Production release** — coherent generation. *(audit §36.13; certification receipt required)*

### X06 — 15 evidence-gated targets

- [ ] **X06-01 · REAPSELF & REAP** — DICTIONARY validation. *(audit §3.14; certification receipt required)*
- [ ] **X06-02 · REAPSELF & REAP** — BITPACK validation. *(audit §3.15; certification receipt required)*
- [ ] **X06-03 · Deep2 inference** — Norm parity. *(audit §4.13; certification receipt required)*
- [ ] **X06-04 · Deep2 inference** — Q/K/V projection parity. *(audit §4.14; certification receipt required)*
- [ ] **X06-05 · Deep2 inference** — RoPE parity. *(audit §4.15; certification receipt required)*
- [ ] **X06-06 · Beaconism residency** — VRAM accounting includes externally reserved allocations. *(audit §1.13; certification receipt required)*
- [ ] **X06-07 · Beaconism residency** — Failed admission leaves accounting/state unchanged. *(audit §1.14; certification receipt required)*
- [ ] **X06-08 · Beaconism residency** — Eviction is deterministic under budget pressure. *(audit §1.15; certification receipt required)*
- [ ] **X06-09 · Original architecture & backends** — Q6_K GEMV. *(audit §5.13; certification receipt required)*
- [ ] **X06-10 · Original architecture & backends** — Other advertised quant formats. *(audit §5.14; certification receipt required)*
- [ ] **X06-11 · Original architecture & backends** — FP16/FP32 paths. *(audit §5.15; certification receipt required)*
- [ ] **X06-12 · Expanded IDE & launcher** — **actual GUI startup**. *(audit §27.14; certification receipt required)*
- [ ] **X06-13 · Expanded IDE & launcher** — open/save/save-as; *(audit §15.1; certification receipt required)*
- [ ] **X06-14 · Production release** — long-context test. *(audit §36.14; certification receipt required)*
- [ ] **X06-15 · Production release** — RAM/VRAM bounds. *(audit §36.15; certification receipt required)*

### X07 — 15 evidence-gated targets

- [ ] **X07-01 · REAPSELF & REAP** — DELTA validation. *(audit §3.16; certification receipt required)*
- [ ] **X07-02 · REAPSELF & REAP** — RLE validation. *(audit §3.17; certification receipt required)*
- [ ] **X07-03 · REAPSELF & REAP** — LZ validation. *(audit §3.18; certification receipt required)*
- [ ] **X07-04 · Deep2 inference** — Attention score parity. *(audit §4.16; certification receipt required)*
- [ ] **X07-05 · Deep2 inference** — Softmax parity. *(audit §4.17; certification receipt required)*
- [ ] **X07-06 · Deep2 inference** — KV read/write parity. *(audit §4.18; certification receipt required)*
- [ ] **X07-07 · Beaconism residency** — Predictive prefetch cannot starve demand loads. *(audit §1.16; certification receipt required)*
- [ ] **X07-08 · Beaconism residency** — Device-resident leases survive only their valid epoch. *(audit §1.17; certification receipt required)*
- [ ] **X07-09 · Beaconism residency** — GPU quarantine removes unsafe devices from placement. *(audit §1.18; certification receipt required)*
- [ ] **X07-10 · Original architecture & backends** — Fused quant GEMV. *(audit §5.16; certification receipt required)*
- [ ] **X07-11 · Original architecture & backends** — Bounded command submissions. *(audit §5.17; certification receipt required)*
- [ ] **X07-12 · Expanded IDE & launcher** — dirty-state tracking; *(audit §15.2; certification receipt required)*
- [ ] **X07-13 · Expanded IDE & launcher** — encoding; *(audit §15.3; certification receipt required)*
- [ ] **X07-14 · Production release** — IDE startup. *(audit §36.16; certification receipt required)*
- [ ] **X07-15 · Production release** — terminal. *(audit §36.17; certification receipt required)*

### X08 — 15 evidence-gated targets

- [ ] **X08-01 · REAPSELF & REAP** — ENTROPY validation. *(audit §3.19; certification receipt required)*
- [ ] **X08-02 · REAPSELF & REAP** — Canonical metadata/reference fields. *(audit §3.20; certification receipt required)*
- [ ] **X08-03 · REAPSELF & REAP** — CPU entropy decoder exactness. *(audit §3.21; certification receipt required)*
- [ ] **X08-04 · Deep2 inference** — FFN parity. *(audit §4.19; certification receipt required)*
- [ ] **X08-05 · Deep2 inference** — MoE router parity. *(audit §4.20; certification receipt required)*
- [ ] **X08-06 · Deep2 inference** — Expert GEMV parity. *(audit §4.21; certification receipt required)*
- [ ] **X08-07 · Beaconism residency** — Re-admission requires a clean device/runtime state. *(audit §1.19; certification receipt required)*
- [ ] **X08-08 · Beaconism residency** — Dual-GPU placement maintains ownership information. *(audit §1.20; certification receipt required)*
- [ ] **X08-09 · Original architecture & backends** — Attention kernels. *(audit §5.18; certification receipt required)*
- [ ] **X08-10 · Original architecture & backends** — RoPE. *(audit §5.19; certification receipt required)*
- [ ] **X08-11 · Expanded IDE & launcher** — tabs; *(audit §15.4; certification receipt required)*
- [ ] **X08-12 · Expanded IDE & launcher** — document identity; *(audit §15.5; certification receipt required)*
- [ ] **X08-13 · Production release** — DAP. *(audit §36.18; certification receipt required)*
- [ ] **X08-14 · Production release** — browser. *(audit §36.19; certification receipt required)*
- [ ] **X08-15 · Production release** — agent tool execution. *(audit §36.20; certification receipt required)*

### X09 — 15 evidence-gated targets

- [ ] **X09-01 · REAPSELF & REAP** — Fenwick rescaling exactness. *(audit §3.22; certification receipt required)*
- [ ] **X09-02 · REAPSELF & REAP** — **GPU entropy decoder CPU parity.** *(audit §3.23; certification receipt required)*
- [ ] **X09-03 · REAPSELF & REAP** — Corrupt block rejection. *(audit §3.24; certification receipt required)*
- [ ] **X09-04 · Deep2 inference** — Residual parity. *(audit §4.22; certification receipt required)*
- [ ] **X09-05 · Deep2 inference** — lm_head parity. *(audit §4.23; certification receipt required)*
- [ ] **X09-06 · Beaconism residency** — Cross-GPU migration/reconstruction has explicit ownership. *(audit §1.21; certification receipt required)*
- [ ] **X09-07 · Beaconism residency** — CPU fallback releases GPU reservations correctly. *(audit §1.22; certification receipt required)*
- [ ] **X09-08 · Original architecture & backends** — Norm. *(audit §5.20; certification receipt required)*
- [ ] **X09-09 · Original architecture & backends** — activation kernels. *(audit §5.21; certification receipt required)*
- [ ] **X09-10 · Expanded IDE & launcher** — failed-load rollback; *(audit §15.6; certification receipt required)*
- [ ] **X09-11 · Expanded IDE & launcher** — undo/redo; *(audit §15.7; certification receipt required)*
- [ ] **X09-12 · Expanded IDE & launcher** — search/replace; *(audit §15.8; certification receipt required)*
- [ ] **X09-13 · Production release** — ScreenPilot capture. *(audit §36.21; certification receipt required)*
- [ ] **X09-14 · Production release** — vision inference if advertised. *(audit §36.22; certification receipt required)*
- [ ] **X09-15 · Production release** — launcher from clean machine. *(audit §36.23; certification receipt required)*

### X10 — 15 evidence-gated targets

- [ ] **X10-01 · REAPSELF & REAP** — Streaming encoder ownership. *(audit §3.25; certification receipt required)*
- [ ] **X10-02 · REAPSELF & REAP** — Streaming decoder ownership. *(audit §3.26; certification receipt required)*
- [ ] **X10-03 · Deep2 inference** — Prefill logits parity. *(audit §4.24; certification receipt required)*
- [ ] **X10-04 · Deep2 inference** — Decode logits parity. *(audit §4.25; certification receipt required)*
- [ ] **X10-05 · Beaconism residency** — Decode cancellation releases every Beaconism reservation. *(audit §1.23; certification receipt required)*
- [ ] **X10-06 · Beaconism residency** — REAPSELF reconstruction uses Beaconism rather than bypassing budgets. *(audit §1.24; certification receipt required)*
- [ ] **X10-07 · Original architecture & backends** — MoE routing. *(audit §5.22; certification receipt required)*
- [ ] **X10-08 · Original architecture & backends** — **Safe native Vulkan MoE without device loss.** *(audit §5.23; certification receipt required)*
- [ ] **X10-09 · Original architecture & backends** — SSM input projection. *(audit §5.24; certification receipt required)*
- [ ] **X10-10 · Expanded IDE & launcher** — large files; *(audit §15.9; certification receipt required)*
- [ ] **X10-11 · Expanded IDE & launcher** — syntax highlighting; *(audit §15.10; certification receipt required)*
- [ ] **X10-12 · Expanded IDE & launcher** — language services; *(audit §15.11; certification receipt required)*
- [ ] **X10-13 · Production release** — package/install. *(audit §36.24; certification receipt required)*
- [ ] **X10-14 · Production release** — binary hashes. *(audit §36.25; certification receipt required)*
- [ ] **X10-15 · Production release** — model hashes. *(audit §36.26; certification receipt required)*

### X11 — 15 evidence-gated targets

- [ ] **X11-01 · REAPSELF & REAP** — Empty-package rejection. *(audit §3.27; certification receipt required)*
- [ ] **X11-02 · REAPSELF & REAP** — Atomic finalization. *(audit §3.28; certification receipt required)*
- [ ] **X11-03 · Deep2 inference** — Argmax parity. *(audit §4.26; certification receipt required)*
- [ ] **X11-04 · Deep2 inference** — Deterministic sampling. *(audit §4.27; certification receipt required)*
- [ ] **X11-05 · Beaconism residency** — L1 cache and Beaconism accounting cannot double-count memory. *(audit §1.25; certification receipt required)*
- [ ] **X11-06 · Beaconism residency** — L2 cache lifetime is independent from RAM/VRAM leases. *(audit §1.26; certification receipt required)*
- [ ] **X11-07 · Beaconism residency** — Evidence ledger rejects reserved-key injection. *(audit §1.27; certification receipt required)*
- [ ] **X11-08 · Original architecture & backends** — **SSM depthwise causal conv1d.** *(audit §5.25; certification receipt required)*
- [ ] **X11-09 · Original architecture & backends** — SSM state update. *(audit §5.26; certification receipt required)*
- [ ] **X11-10 · Original architecture & backends** — GPU entropy decode. *(audit §5.27; certification receipt required)*
- [ ] **X11-11 · Expanded IDE & launcher** — project/workspace; *(audit §15.12; certification receipt required)*
- [ ] **X11-12 · Expanded IDE & launcher** — recent files; *(audit §15.13; certification receipt required)*
- [ ] **X11-13 · Expanded IDE & launcher** — settings; *(audit §15.14; certification receipt required)*
- [ ] **X11-14 · Production release** — source SHA. *(audit §36.27; certification receipt required)*
- [ ] **X11-15 · Production release** — artifact sizes. *(audit §36.28; certification receipt required)*

### X12 — 15 evidence-gated targets

- [ ] **X12-01 · REAPSELF & REAP** — Sharded package identity. *(audit §3.29; certification receipt required)*
- [ ] **X12-02 · REAPSELF & REAP** — Byte-exact tensor reconstruction. *(audit §3.30; certification receipt required)*
- [ ] **X12-03 · Deep2 inference** — Nonfinite rejection. *(audit §4.28; certification receipt required)*
- [ ] **X12-04 · Deep2 inference** — First-divergent-op diagnostics. *(audit §4.29; certification receipt required)*
- [ ] **X12-05 · Deep2 inference** — R19 parity receipt. *(audit §4.30; certification receipt required)*
- [ ] **X12-06 · Beaconism residency** — Evidence fields reject control/newline/separator injection. *(audit §1.28; certification receipt required)*
- [ ] **X12-07 · Beaconism residency** — Malformed findings fail closed. *(audit §1.29; certification receipt required)*
- [ ] **X12-08 · Beaconism residency** — Ledger/report capacity overflow fails closed. *(audit §1.30; certification receipt required)*
- [ ] **X12-09 · Original architecture & backends** — Async entropy ticket completion. *(audit §5.28; certification receipt required)*
- [ ] **X12-10 · Original architecture & backends** — Zero-copy REAPSELF consumer. *(audit §5.29; certification receipt required)*
- [ ] **X12-11 · Original architecture & backends** — Cancellation. *(audit §5.30; certification receipt required)*
- [ ] **X12-12 · Expanded IDE & launcher** — terminal; *(audit §15.15; certification receipt required)*
- [ ] **X12-13 · Expanded IDE & launcher** — build; *(audit §15.16; certification receipt required)*
- [ ] **X12-14 · Production release** — failure/fallback inventory. *(audit §36.29; certification receipt required)*
- [ ] **X12-15 · Production release** — signed/frozen release manifest. *(audit §36.30; certification receipt required)*

### X13 — 15 evidence-gated targets

- [ ] **X13-01 · REAPSELF & REAP** — Package-only loading with original GGUF absent. *(audit §3.31; certification receipt required)*
- [ ] **X13-02 · REAPSELF & REAP** — L1 cache bound. *(audit §3.32; certification receipt required)*
- [ ] **X13-03 · REAPSELF & REAP** — L1 counter overflow/saturation. *(audit §3.33; certification receipt required)*
- [ ] **X13-04 · Deep2 inference** — R20 sustained parity receipt. *(audit §4.31; certification receipt required)*
- [ ] **X13-05 · Deep2 inference** — Multi-token capture. *(audit §4.32; certification receipt required)*
- [ ] **X13-06 · Deep2 inference** — Capture progress reporting. *(audit §4.33; certification receipt required)*
- [ ] **X13-07 · Beaconism residency** — Session reset clears previous evidence and invalid flags. *(audit §1.31; certification receipt required)*
- [ ] **X13-08 · Beaconism residency** — Receipts bind generation, model/package identity and device. *(audit §1.32; certification receipt required)*
- [ ] **X13-09 · Beaconism residency** — Stress test thousands of acquire/release cycles. *(audit §1.33; certification receipt required)*
- [ ] **X13-10 · Original architecture & backends** — Device-loss cleanup. *(audit §5.31; certification receipt required)*
- [ ] **X13-11 · Original architecture & backends** — Quarantine. *(audit §5.32; certification receipt required)*
- [ ] **X13-12 · Expanded IDE & launcher** — run; *(audit §15.17; certification receipt required)*
- [ ] **X13-13 · Expanded IDE & launcher** — debugger; *(audit §15.18; certification receipt required)*
- [ ] **X13-14 · Production release** — consolidate duplicate push-trigger runs where possible; *(audit §29.1; certification receipt required)*
- [ ] **X13-15 · Production release** — Win32 native gate; *(audit §29.2; certification receipt required)*

### X14 — 15 evidence-gated targets

- [ ] **X14-01 · REAPSELF & REAP** — L2 identity. *(audit §3.34; certification receipt required)*
- [ ] **X14-02 · REAPSELF & REAP** — L2 integrity hash. *(audit §3.35; certification receipt required)*
- [ ] **X14-03 · REAPSELF & REAP** — Atomic L2 publication. *(audit §3.36; certification receipt required)*
- [ ] **X14-04 · Deep2 inference** — Truncated/trailing-frame rejection. *(audit §4.34; certification receipt required)*
- [ ] **X14-05 · Deep2 inference** — Cold benchmark. *(audit §4.35; certification receipt required)*
- [ ] **X14-06 · Deep2 inference** — Warm benchmark. *(audit §4.36; certification receipt required)*
- [ ] **X14-07 · Beaconism residency** — Stress concurrent model/request sessions. *(audit §1.34; certification receipt required)*
- [ ] **X14-08 · Beaconism residency** — Stress cancellation during prefetch/decode. *(audit §1.35; certification receipt required)*
- [ ] **X14-09 · Original architecture & backends** — Re-admission. *(audit §5.33; certification receipt required)*
- [ ] **X14-10 · Original architecture & backends** — Shader parity tests. *(audit §5.34; certification receipt required)*
- [ ] **X14-11 · Expanded IDE & launcher** — AI chat; *(audit §15.19; certification receipt required)*
- [ ] **X14-12 · Expanded IDE & launcher** — agent mode; *(audit §15.20; certification receipt required)*
- [ ] **X14-13 · Production release** — closure regression; *(audit §29.3; certification receipt required)*
- [ ] **X14-14 · Production release** — multi-platform compile; *(audit §29.4; certification receipt required)*
- [ ] **X14-15 · Production release** — CTest JUnit; *(audit §29.5; certification receipt required)*

### X15 — 15 evidence-gated targets

- [ ] **X15-01 · REAPSELF & REAP** — Crash recovery. *(audit §3.37; certification receipt required)*
- [ ] **X15-02 · REAPSELF & REAP** — Async decode. *(audit §3.38; certification receipt required)*
- [ ] **X15-03 · REAPSELF & REAP** — Cancellation. *(audit §3.39; certification receipt required)*
- [ ] **X15-04 · Deep2 inference** — Sustained TPS. *(audit §4.37; certification receipt required)*
- [ ] **X15-05 · Deep2 inference** — Long-context test. *(audit §4.38; certification receipt required)*
- [ ] **X15-06 · Beaconism residency** — Stress memory exhaustion. *(audit §1.36; certification receipt required)*
- [ ] **X15-07 · Beaconism residency** — Stress device loss/quarantine. *(audit §1.37; certification receipt required)*
- [ ] **X15-08 · Original architecture & backends** — R9700 certification. *(audit §5.35; certification receipt required)*
- [ ] **X15-09 · Original architecture & backends** — 7800 XT certification. *(audit §5.36; certification receipt required)*
- [ ] **X15-10 · Expanded IDE & launcher** — model selector; *(audit §15.21; certification receipt required)*
- [ ] **X15-11 · Expanded IDE & launcher** — errors/diagnostics; *(audit §15.22; certification receipt required)*
- [ ] **X15-12 · Expanded IDE & launcher** — shutdown/restart; *(audit §15.23; certification receipt required)*
- [ ] **X15-13 · Production release** — artifact retention; *(audit §29.6; certification receipt required)*
- [ ] **X15-14 · Production release** — source SHA attached to results; *(audit §29.7; certification receipt required)*
- [ ] **X15-15 · Production release** — negative tests; *(audit §29.8; certification receipt required)*

### X16 — 15 evidence-gated targets

- [ ] **X16-01 · REAPSELF & REAP** — Device lease integration. *(audit §3.40; certification receipt required)*
- [ ] **X16-02 · REAPSELF & REAP** — Zero-copy reconstructed tensor consumption. *(audit §3.41; certification receipt required)*
- [ ] **X16-03 · Deep2 inference** — Concurrent requests. *(audit §4.39; certification receipt required)*
- [ ] **X16-04 · Deep2 inference** — Cancellation under load. *(audit §4.40; certification receipt required)*
- [ ] **X16-05 · Beaconism residency** — Prove zero outstanding leases after shutdown. *(audit §1.38; certification receipt required)*
- [ ] **X16-06 · Beaconism residency** — Pass Windows residency CTests. *(audit §1.39; certification receipt required)*
- [ ] **X16-07 · Original architecture & backends** — Stable adapter identities. *(audit §6.1; certification receipt required)*
- [ ] **X16-08 · Original architecture & backends** — Layer-placement planner. *(audit §6.2; certification receipt required)*
- [ ] **X16-09 · Original architecture & backends** — R9700/7800 XT assignment. *(audit §6.3; certification receipt required)*
- [ ] **X16-10 · Expanded IDE & launcher** — crash recovery; *(audit §15.24; certification receipt required)*
- [ ] **X16-11 · Expanded IDE & launcher** — end-to-end acceptance. *(audit §15.25; certification receipt required)*
- [ ] **X16-12 · Expanded IDE & launcher** — launch; *(audit §16.1; certification receipt required)*
- [ ] **X16-13 · Production release** — failure logs retained; *(audit §29.9; certification receipt required)*
- [ ] **X16-14 · Production release** — release workflow; *(audit §29.10; certification receipt required)*
- [ ] **X16-15 · Production release** — required branch checks; *(audit §29.11; certification receipt required)*

### X17 — 15 evidence-gated targets

- [ ] **X17-01 · REAPSELF & REAP** — Beaconism integration. *(audit §3.42; certification receipt required)*
- [ ] **X17-02 · REAPSELF & REAP** — CPU package-only inference. *(audit §3.43; certification receipt required)*
- [ ] **X17-03 · Deep2 inference** — Clean shutdown. *(audit §4.41; certification receipt required)*
- [ ] **X17-04 · Deep2 inference** — Reference-vs-native coherent generation. *(audit §4.42; certification receipt required)*
- [ ] **X17-05 · Beaconism residency** — Pass actual R9700/RX 7800 XT pressure testing. *(audit §1.40; certification receipt required)*
- [ ] **X17-06 · Beaconism residency** — Produce bounded RAM/VRAM receipt. *(audit §1.41; certification receipt required)*
- [ ] **X17-07 · Beaconism residency** — Produce race/deadlock/lifetime receipt. *(audit §1.42; certification receipt required)*
- [ ] **X17-08 · Original architecture & backends** — Per-device residency budgets. *(audit §6.4; certification receipt required)*
- [ ] **X17-09 · Original architecture & backends** — Cross-device synchronization. *(audit §6.5; certification receipt required)*
- [ ] **X17-10 · Original architecture & backends** — Transfer ownership. *(audit §6.6; certification receipt required)*
- [ ] **X17-11 · Expanded IDE & launcher** — attach if advertised; *(audit §16.2; certification receipt required)*
- [ ] **X17-12 · Expanded IDE & launcher** — breakpoints; *(audit §16.3; certification receipt required)*
- [ ] **X17-13 · Expanded IDE & launcher** — conditional breakpoints if advertised; *(audit §16.4; certification receipt required)*
- [ ] **X17-14 · Production release** — no certification from queued/skipped jobs. *(audit §29.12; certification receipt required)*
- [ ] **X17-15 · Production release** — configure from clean checkout; *(audit §28.1; certification receipt required)*

### X18 — 15 evidence-gated targets

- [ ] **X18-01 · REAPSELF & REAP** — Vulkan package-only inference. *(audit §3.44; certification receipt required)*
- [ ] **X18-02 · REAPSELF & REAP** — Coherent generation. *(audit §3.45; certification receipt required)*
- [ ] **X18-03 · Deep2 inference** — Production certificate. *(audit §4.43; certification receipt required)*
- [ ] **X18-04 · Deep2 inference** — reset; *(audit §10.1; certification receipt required)*
- [ ] **X18-05 · Deep2 inference** — position bounds; *(audit §10.2; certification receipt required)*
- [ ] **X18-06 · Beaconism residency** — Publish Beaconism certification artifact. *(audit §1.43; certification receipt required)*
- [ ] **X18-07 · Beaconism residency** — File-backed tensor identity. *(audit §9.1; certification receipt required)*
- [ ] **X18-08 · Beaconism residency** — transactional patch publication. *(audit §9.2; certification receipt required)*
- [ ] **X18-09 · Original architecture & backends** — KV ownership. *(audit §6.7; certification receipt required)*
- [ ] **X18-10 · Original architecture & backends** — REAPSELF leases per device. *(audit §6.8; certification receipt required)*
- [ ] **X18-11 · Original architecture & backends** — Device failure isolation. *(audit §6.9; certification receipt required)*
- [ ] **X18-12 · Expanded IDE & launcher** — step in/out/over; *(audit §16.5; certification receipt required)*
- [ ] **X18-13 · Expanded IDE & launcher** — continue; *(audit §16.6; certification receipt required)*
- [ ] **X18-14 · Production release** — build Release; *(audit §28.2; certification receipt required)*
- [ ] **X18-15 · Production release** — build without accidental archived source inclusion; *(audit §28.3; certification receipt required)*

### X19 — 15 evidence-gated targets

- [ ] **X19-01 · REAPSELF & REAP** — Long-context generation. *(audit §3.46; certification receipt required)*
- [ ] **X19-02 · REAPSELF & REAP** — Multi-session use. *(audit §3.47; certification receipt required)*
- [ ] **X19-03 · REAPSELF & REAP** — Memoryless/no-original-file acceptance. *(audit §3.48; certification receipt required)*
- [ ] **X19-04 · Deep2 inference** — sequence isolation; *(audit §10.3; certification receipt required)*
- [ ] **X19-05 · Deep2 inference** — cancellation reset; *(audit §10.4; certification receipt required)*
- [ ] **X19-06 · Deep2 inference** — model unload reset; *(audit §10.5; certification receipt required)*
- [ ] **X19-07 · Beaconism residency** — rollback. *(audit §9.3; certification receipt required)*
- [ ] **X19-08 · Beaconism residency** — bounded replacement memory. *(audit §9.4; certification receipt required)*
- [ ] **X19-09 · Beaconism residency** — patch removal. *(audit §9.5; certification receipt required)*
- [ ] **X19-10 · Original architecture & backends** — Quarantine only failing GPU. *(audit §6.10; certification receipt required)*
- [ ] **X19-11 · Original architecture & backends** — Rebalance/fallback. *(audit §6.11; certification receipt required)*
- [ ] **X19-12 · Expanded IDE & launcher** — pause; *(audit §16.7; certification receipt required)*
- [ ] **X19-13 · Expanded IDE & launcher** — variables; *(audit §16.8; certification receipt required)*
- [ ] **X19-14 · Production release** — have correct include dependencies; *(audit §28.4; certification receipt required)*
- [ ] **X19-15 · Production release** — correct linker dependencies; *(audit §28.5; certification receipt required)*

### X20 — 15 evidence-gated targets

- [ ] **X20-01 · REAPSELF & REAP** — Performance comparison against GGUF. *(audit §3.49; certification receipt required)*
- [ ] **X20-02 · REAPSELF & REAP** — Release certification. *(audit §3.50; certification receipt required)*
- [ ] **X20-03 · REAPSELF & REAP** — Strict GGUF parsing. *(audit §2.1; certification receipt required)*
- [ ] **X20-04 · Deep2 inference** — request unload reset; *(audit §10.6; certification receipt required)*
- [ ] **X20-05 · Deep2 inference** — prefill→decode transition; *(audit §10.7; certification receipt required)*
- [ ] **X20-06 · Deep2 inference** — long-context wrap protection; *(audit §10.8; certification receipt required)*
- [ ] **X20-07 · Beaconism residency** — patch toggle restoration. *(audit §9.6; certification receipt required)*
- [ ] **X20-08 · Beaconism residency** — concurrent readers. *(audit §9.7; certification receipt required)*
- [ ] **X20-09 · Original architecture & backends** — No duplicate tensor uploads. *(audit §6.12; certification receipt required)*
- [ ] **X20-10 · Original architecture & backends** — Concurrent requests. *(audit §6.13; certification receipt required)*
- [ ] **X20-11 · Expanded IDE & launcher** — stack; *(audit §16.9; certification receipt required)*
- [ ] **X20-12 · Expanded IDE & launcher** — threads; *(audit §16.10; certification receipt required)*
- [ ] **X20-13 · Production release** — zero unresolved externals; *(audit §28.6; certification receipt required)*
- [ ] **X20-14 · Production release** — zero production placeholder stubs; *(audit §28.7; certification receipt required)*
- [ ] **X20-15 · Production release** — deterministic feature switches; *(audit §28.8; certification receipt required)*

### X21 — 15 evidence-gated targets

- [ ] **X21-01 · REAPSELF & REAP** — All supported GGUF tensor types. *(audit §2.2; certification receipt required)*
- [ ] **X21-02 · REAPSELF & REAP** — Shard enumeration and case-preserving identity. *(audit §2.3; certification receipt required)*
- [ ] **X21-03 · REAPSELF & REAP** — Correct tensor-offset arithmetic. *(audit §2.4; certification receipt required)*
- [ ] **X21-04 · Deep2 inference** — concurrent sessions; *(audit §10.9; certification receipt required)*
- [ ] **X21-05 · Deep2 inference** — CPU/GPU parity; *(audit §10.10; certification receipt required)*
- [ ] **X21-06 · Beaconism residency** — mapping lifetime. *(audit §9.8; certification receipt required)*
- [ ] **X21-07 · Beaconism residency** — cache eviction. *(audit §9.9; certification receipt required)*
- [ ] **X21-08 · Original architecture & backends** — Sustained generation. *(audit §6.14; certification receipt required)*
- [ ] **X21-09 · Original architecture & backends** — Actual dual-GPU certification. *(audit §6.15; certification receipt required)*
- [ ] **X21-10 · Expanded IDE & launcher** — stdout/stderr; *(audit §16.11; certification receipt required)*
- [ ] **X21-11 · Expanded IDE & launcher** — working directory; *(audit §16.12; certification receipt required)*
- [ ] **X21-12 · Expanded IDE & launcher** — executable arguments; *(audit §16.13; certification receipt required)*
- [ ] **X21-13 · Production release** — tests registered with CTest; *(audit §28.9; certification receipt required)*
- [ ] **X21-14 · Production release** — install/package correctly. *(audit §28.10; certification receipt required)*
- [ ] **X21-15 · Production release** — clean Release binaries; *(audit §30.1; certification receipt required)*

### X22 — 15 evidence-gated targets

- [ ] **X22-01 · REAPSELF & REAP** — Overflow-safe size calculations. *(audit §2.5; certification receipt required)*
- [ ] **X22-02 · REAPSELF & REAP** — Expert/router discovery. *(audit §2.6; certification receipt required)*
- [ ] **X22-03 · Deep2 inference** — multi-GPU ownership; *(audit §10.11; certification receipt required)*
- [ ] **X22-04 · Deep2 inference** — deterministic regression tests. *(audit §10.12; certification receipt required)*
- [ ] **X22-05 · Beaconism residency** — Beaconism integration. *(audit §9.10; certification receipt required)*
- [ ] **X22-06 · Beaconism residency** — failure recovery. *(audit §9.11; certification receipt required)*
- [ ] **X22-07 · Original architecture & backends** — scalar reference correctness; *(audit §7.1; certification receipt required)*
- [ ] **X22-08 · Original architecture & backends** — SIMD paths; *(audit §7.2; certification receipt required)*
- [ ] **X22-09 · Original architecture & backends** — Q4/Q6/etc. dequant/GEMV; *(audit §7.3; certification receipt required)*
- [ ] **X22-10 · Expanded IDE & launcher** — termination; *(audit §16.14; certification receipt required)*
- [ ] **X22-11 · Expanded IDE & launcher** — restart; *(audit §16.15; certification receipt required)*
- [ ] **X22-12 · Expanded IDE & launcher** — stale-session cleanup; *(audit §16.16; certification receipt required)*
- [ ] **X22-13 · Production release** — runtime dependencies; *(audit §30.2; certification receipt required)*
- [ ] **X22-14 · Production release** — Vulkan requirements; *(audit §30.3; certification receipt required)*
- [ ] **X22-15 · Production release** — WebView requirements; *(audit §30.4; certification receipt required)*

### X23 — 15 evidence-gated targets

- [ ] **X23-01 · REAPSELF & REAP** — Static reduction policy. *(audit §2.7; certification receipt required)*
- [ ] **X23-02 · REAPSELF & REAP** — Dynamic/calibrated policy where enabled. *(audit §2.8; certification receipt required)*
- [ ] **X23-03 · Deep2 inference** — tokenizer metadata validation; *(audit §11.1; certification receipt required)*
- [ ] **X23-04 · Deep2 inference** — encode/decode parity; *(audit §11.2; certification receipt required)*
- [ ] **X23-05 · Beaconism residency** — stress test. *(audit §9.12; certification receipt required)*
- [ ] **X23-06 · Beaconism residency** — repeated model load/unload; *(audit §35.1; certification receipt required)*
- [ ] **X23-07 · Beaconism residency** — hundreds/thousands of generation requests; *(audit §35.2; certification receipt required)*
- [ ] **X23-08 · Original architecture & backends** — attention; *(audit §7.4; certification receipt required)*
- [ ] **X23-09 · Original architecture & backends** — MoE; *(audit §7.5; certification receipt required)*
- [ ] **X23-10 · Original architecture & backends** — SSM; *(audit §7.6; certification receipt required)*
- [ ] **X23-11 · Expanded IDE & launcher** — repeated sessions; *(audit §16.17; certification receipt required)*
- [ ] **X23-12 · Expanded IDE & launcher** — acceptance test. *(audit §16.18; certification receipt required)*
- [ ] **X23-13 · Expanded IDE & launcher** — process creation; *(audit §17.1; certification receipt required)*
- [ ] **X23-14 · Production release** — configuration; *(audit §30.5; certification receipt required)*
- [ ] **X23-15 · Production release** — licenses; *(audit §30.6; certification receipt required)*

### X24 — 15 evidence-gated targets

- [ ] **X24-01 · REAPSELF & REAP** — Preserve mandatory dense tensors. *(audit §2.9; certification receipt required)*
- [ ] **X24-02 · REAPSELF & REAP** — Preserve architecture metadata. *(audit §2.10; certification receipt required)*
- [ ] **X24-03 · Deep2 inference** — special tokens; *(audit §11.3; certification receipt required)*
- [ ] **X24-04 · Deep2 inference** — templates; *(audit §11.4; certification receipt required)*
- [ ] **X24-05 · Deep2 inference** — incremental UTF-8; *(audit §11.5; certification receipt required)*
- [ ] **X24-06 · Beaconism residency** — cancellation storm; *(audit §35.3; certification receipt required)*
- [ ] **X24-07 · Beaconism residency** — agent tool storm; *(audit §35.4; certification receipt required)*
- [ ] **X24-08 · Beaconism residency** — IDE open/close; *(audit §35.5; certification receipt required)*
- [ ] **X24-09 · Original architecture & backends** — entropy decoding; *(audit §7.7; certification receipt required)*
- [ ] **X24-10 · Original architecture & backends** — tokenizer; *(audit §7.8; certification receipt required)*
- [ ] **X24-11 · Original architecture & backends** — deterministic reference logits; *(audit §7.9; certification receipt required)*
- [ ] **X24-12 · Expanded IDE & launcher** — cwd; *(audit §17.2; certification receipt required)*
- [ ] **X24-13 · Expanded IDE & launcher** — environment; *(audit §17.3; certification receipt required)*
- [ ] **X24-14 · Production release** — model/package locations; *(audit §30.7; certification receipt required)*
- [ ] **X24-15 · Production release** — version metadata; *(audit §30.8; certification receipt required)*

### X25 — 15 evidence-gated targets

- [ ] **X25-01 · REAPSELF & REAP** — Preserve tokenizer. *(audit §2.11; certification receipt required)*
- [ ] **X25-02 · REAPSELF & REAP** — Preserve chat/template metadata. *(audit §2.12; certification receipt required)*
- [ ] **X25-03 · REAPSELF & REAP** — Correct expert remapping. *(audit §2.13; certification receipt required)*
- [ ] **X25-04 · Deep2 inference** — split multibyte characters; *(audit §11.6; certification receipt required)*
- [ ] **X25-05 · Deep2 inference** — invalid Unicode; *(audit §11.7; certification receipt required)*
- [ ] **X25-06 · Deep2 inference** — replacement behavior; *(audit §11.8; certification receipt required)*
- [ ] **X25-07 · Beaconism residency** — GPU memory pressure; *(audit §35.6; certification receipt required)*
- [ ] **X25-08 · Beaconism residency** — malformed packages; *(audit §35.7; certification receipt required)*
- [ ] **X25-09 · Beaconism residency** — corrupted cache; *(audit §35.8; certification receipt required)*
- [ ] **X25-10 · Original architecture & backends** — thread scaling; *(audit §7.10; certification receipt required)*
- [ ] **X25-11 · Original architecture & backends** — fallback correctness; *(audit §7.11; certification receipt required)*
- [ ] **X25-12 · Expanded IDE & launcher** — stdin; *(audit §17.4; certification receipt required)*
- [ ] **X25-13 · Expanded IDE & launcher** — stdout; *(audit §17.5; certification receipt required)*
- [ ] **X25-14 · Production release** — installer/portable distribution as intended; *(audit §30.9; certification receipt required)*
- [ ] **X25-15 · Production release** — uninstall/update behavior; *(audit §30.10; certification receipt required)*

## Exit criteria

After all 375 checkboxes have actual evidence, certify the exact release SHA using a fresh Windows x64 build, native CTest, GPU parity and stability runs, complete IDE/agent/runtime smoke, executable and model hashes, dependency/stub inventory, and signed/frozen release manifest. No progress percentage is implied by these planned boxes.
