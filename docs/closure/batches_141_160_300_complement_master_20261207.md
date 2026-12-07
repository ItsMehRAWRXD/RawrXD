# RawrXD Wave 22 — B141–160: 10 primary + 10 kicker, 300 master-linked acceptance checks

**Pinned integration base:** `2827d86298c7b6a283bb3f3e9da2e726eb472249`; canonical [465 unique requirements](./31_batch_465_target_ledger_20261207.md), blob `99e590dd5852d1269edcd9bd0c8ca93d841eb7a5`.
**Cross-wave anchor:** [PR #211 B121–140](https://github.com/ItsMehRAWRXD/RawrXD/pull/211), pinned head `68c1f582ec1b24e159d415a80730508bb108cf48`. [PR #212](https://github.com/ItsMehRAWRXD/RawrXD/pull/212) is a competing, nonidentical B121–140 proposal and **must be reconciled before release**. The two definitions must not silently be mixed.

## Accounting

This wave schedules **300 distinct original master IDs, not 300 newly implemented features**. First six 15-target batches repeat the six highest-priority ledgers (90 source-bound rechecks). B147–B160 contain **165 requirements missing from the pinned PR #211 rotation** plus 45 further cross-component rechecks. Union of these 300 and PR #211's 300 equals **all 465 canonical IDs**, with 135 planned rechecks; it does not assert any source/test/hardware certification. All boxes start unchecked. No deleted or waived requirement.

### First 3/15 finisher priorities per ledger

| Ledger | First | Second | Third |
|---|---|---|---|
| REAPSELF | 01.01 package-only run | 01.02 RAW/ZERO byte parity | 01.03 CONSTANT/REPEAT parity |
| Deep2 | 02.01 CPU logits | 02.02 native logits | 02.03 first divergent op |
| Beaconism | 03.01 qualified admission | 03.02 reject stale releases | 03.03 coalesce acquisitions |
| Original arch | 04.01 immutable bytes | 04.02 transactional patches | 04.03 base replay |
| Expanded IDE | 05.01 dirty-state save | 05.02 failed-load tab recovery | 05.03 identity |
| Production | 06.01 release scripts | 06.02 exact source SHA | 06.03 receipt provenance |

### Status and source rules

A check is complete only when the **source change is on the intended shipping branch** and its test name, exact source/build/model hashes, raw logs and native Win32/AMD physical evidence (when relevant) are attached. CI queued, mock PASS, PR mergeability, source-only fixture and documentation cannot imply operational or release acceptance. `PROMOTE=0`.

## Batch 141 / primary — REAPSELF: package-only reconstruction and all codec families (15 checks)

- [ ] **W141.01** [master:01.01] Prove package-only reconstruction with original GGUF absent — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.02** [master:01.02] Confirm RAW and ZERO codec byte parity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.03** [master:01.03] Confirm CONSTANT and REPEAT codec byte parity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.04** [master:01.04] Confirm DICTIONARY reference bounds — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.05** [master:01.05] Confirm BITPACK and DELTA parity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.06** [master:01.06] Confirm RLE and LZ parity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.07** [master:01.07] Prove range-entropy decoder exactness — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.08** [master:01.08] Verify GPU Fenwick decoder against CPU on every record — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.09** [master:01.09] Reject corrupt record before output publication — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.10** [master:01.10] Bound transient scratch workspace — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.11** [master:01.11] Enforce host-only Beaconism admission in memoryless mode — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.12** [master:01.12] Release generation-qualified reservations on every exit — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.13** [master:01.13] Verify package identity and L2 checksums — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.14** [master:01.14] Connect device-resident reconstruction to consumers — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W141.15** [master:01.15] Produce reproducible standalone REAPSELF certificate — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 142 / primary — Deep2: numerical parity, native operators and KV (15 checks)

- [ ] **W142.01** [master:02.01] Capture CPU reference prefill logits — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.02** [master:02.02] Capture native prefill logits — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.03** [master:02.03] Report first-divergent token/op — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.04** [master:02.04] Verify Q4_K lm_head GEMV parity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.05** [master:02.05] Verify Q6_K dequant/GEMV parity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.06** [master:02.06] Verify MXFP4 router/expert parity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.07** [master:02.07] Complete SSM causal convolution — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.08** [master:02.08] Complete SSM recurrent update — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.09** [master:02.09] Complete gated attention parity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.10** [master:02.10] Enable safe native Vulkan MoE routing — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.11** [master:02.11] Prove persistent KV read/write ownership — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.12** [master:02.12] Verify multistep prefill-to-decode parity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.13** [master:02.13] Sustain dual-GPU decoding without fallback — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.14** [master:02.14] Measure decode TPS and memory at fixed SHA — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W142.15** [master:02.15] Issue R19/R20 native runtime acceptance receipts — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 143 / primary — Beaconism: lifetime, memoryless and dual-GPU residency (15 checks)

- [ ] **W143.01** [master:03.01] Enforce generation-qualified admission/release — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.02** [master:03.02] Reject stale/double lease release — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.03** [master:03.03] Coalesce same-tensor concurrent acquisitions — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.04** [master:03.04] Preserve pinned residency through eviction — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.05** [master:03.05] Bound prefetch queue and cancellation — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.06** [master:03.06] Drain shutdown futures before destruction — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.07** [master:03.07] Verify reentrant observer callbacks — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.08** [master:03.08] Account RAM alignment and mapped bytes — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.09** [master:03.09] Account external GPU reservations — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.10** [master:03.10] Reject device-unsafe placement after quarantine — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.11** [master:03.11] Recover only drained device generations — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.12** [master:03.12] Track cross-GPU ownership and transfers — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.13** [master:03.13] Prove no memoryless host-to-GPU spill — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.14** [master:03.14] Stress concurrent session acquire/release — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W143.15** [master:03.15] Certify live R9700/RX7800XT memory bounds — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 144 / primary — Original architecture: immutable tensor backing and hotpatches (15 checks)

- [ ] **W144.01** [master:04.01] Use actual immutable file-backed tensor bytes — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.02** [master:04.02] Enforce transactional patch publication — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.03** [master:04.03] Reconstruct base before patch reapply — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.04** [master:04.04] Check patch toggle and removal rollback — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.05** [master:04.05] Bound base-plus-patch-plus-staging memory — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.06** [master:04.06] Resolve real native backend entrypoints — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.07** [master:04.07] Exclude archived linker stubs — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.08** [master:04.08] Validate model architecture metadata — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.09** [master:04.09] Connect canonical REAP ROM loader — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.10** [master:04.10] Connect native emulator execution — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.11** [master:04.11] Verify MASM symbol ownership — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.12** [master:04.12] Connect GPU tensor consumption — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.13** [master:04.13] Verify CPU/GPU architecture parity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.14** [master:04.14] Test source-independent runtime reload — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W144.15** [master:04.15] Produce original architecture runtime certificate — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 145 / primary — Expanded IDE: editor, debugger, terminal and integration (15 checks)

- [ ] **W145.01** [master:05.01] Preserve dirty-state across failed save — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.02** [master:05.02] Restore active tab selection on load failure — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.03** [master:05.03] Validate all tab identity boundaries — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.04** [master:05.04] Recover UTF-8 and unsaved document sessions — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.05** [master:05.05] Test canonical GUI launcher from clean checkout — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.06** [master:05.06] Run Win32 terminal lifecycle smoke — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.07** [master:05.07] Run DAP launch/step/stop smoke — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.08** [master:05.08] Verify browser HTTPS and DOM — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.09** [master:05.09] Verify workspace indexing and file search — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.10** [master:05.10] Verify model selector and backend discovery — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.11** [master:05.11] Verify agent tool permissions and cancellation — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.12** [master:05.12] Connect Sunshine lifecycle to IDE — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.13** [master:05.13] Connect ScreenPilot vision inference — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.14** [master:05.14] Run repeated IDE cold-start and shutdown — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W145.15** [master:05.15] Certify editor+AI+agent E2E workflow — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 146 / primary — Production release: exact-SHA certification and distribution (15 checks)

- [ ] **W146.01** [master:06.01] Parse-check release verification scripts — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.02** [master:06.02] Reject certification without source SHA — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.03** [master:06.03] Verify receipt-to-source identity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.04** [master:06.04] Check artifact length, checksum and mutation — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.05** [master:06.05] Preserve failed-job logs — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.06** [master:06.06] Generate CTest JUnit artifacts — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.07** [master:06.07] Build Win32 native Release cleanly — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.08** [master:06.08] Build Linux reference closure targets — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.09** [master:06.09] Detect unresolved symbols and no-op stubs — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.10** [master:06.10] Build independently reproducible package — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.11** [master:06.11] Inventory shipping binary dependencies — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.12** [master:06.12] Capture dual-GPU hardware receipts — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.13** [master:06.13] Perform clean-machine installer smoke — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.14** [master:06.14] Freeze signed release manifest and hashes — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W146.15** [master:06.15] Publish only after all mandatory gates PASS — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 147 / primary — Cross-component completion / evidence (15 checks)

- [ ] **W147.01** [master:31.02] Record REAPSELF package loading time — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.02** [master:27.02] Validate patch type — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.03** [master:28.02] Enumerate installed voices — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.04** [master:29.02] Load persisted settings — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.05** [master:30.02] Deduplicate redundant CI triggers — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.06** [master:07.03] Validate Q4_K packed block geometry — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.07** [master:08.03] Implement depthwise causal conv1d — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.08** [master:09.03] Verify expert weight quantization — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.09** [master:10.03] Match Fenwick rescale threshold — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.10** [master:11.03] Enforce per-device residency limits — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.11** [master:12.03] Validate Q6_K unpacking — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.12** [master:13.03] Isolate concurrent session KV — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.13** [master:07.01] Enumerate R9700 and RX7800XT physical adapters — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.14** [master:08.01] Discover SSM architecture in model metadata — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W147.15** [master:09.01] Validate expert count and active-expert metadata — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 148 / primary — Cross-component completion / evidence (15 checks)

- [ ] **W148.01** [master:14.03] Preserve architecture special tokens — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.02** [master:15.03] Identify Nemotron hybrid blocks — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.03** [master:16.03] Validate completion request JSON — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.04** [master:31.03] Measure cold prefill TPS — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.05** [master:17.03] Select provider model — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.06** [master:18.03] Bind authorized model endpoint — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.07** [master:19.03] Set and clear breakpoints — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.08** [master:20.03] Inject environment block — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.09** [master:21.03] Navigate forward/back — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.10** [master:22.03] Enforce user action permissions — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.11** [master:23.03] Link native IDE command — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.12** [master:24.03] Enumerate stored tensors — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.13** [master:10.01] Freeze CPU range-coder golden vectors — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.14** [master:11.01] Record exact physical GPU identities — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W148.15** [master:12.01] Choose deterministic scalar baseline — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 149 / primary — Cross-component completion / evidence (15 checks)

- [ ] **W149.01** [master:25.03] Implement memory address model — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.02** [master:26.03] Select REAP package — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.03** [master:27.03] Validate patch range — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.04** [master:28.03] Select requested voice — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.05** [master:29.03] Apply environment overrides — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.06** [master:30.03] Compile clean Win32 Release — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.07** [master:07.04] Verify Q4_K block-wise dot products — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.08** [master:08.04] Verify convolution padding boundaries — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.09** [master:09.04] Implement safe expert GEMV dispatch — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.10** [master:10.04] Verify initial range-code bytes — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.11** [master:11.04] Avoid duplicate tensor uploads — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.12** [master:12.04] Validate MXFP4 decoding — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.13** [master:13.01] Reset KV metadata on new request — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.14** [master:14.01] Parse tokenizer metadata safely — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W149.15** [master:15.01] Identify supported dense GPT model — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 150 / primary — Cross-component completion / evidence (15 checks)

- [ ] **W150.01** [master:13.04] Validate prefill-to-decode handoff — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.02** [master:14.04] Handle Harmony and plain templates — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.03** [master:15.04] Identify GPT-OSS MoE — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.04** [master:16.04] Validate chat template selection — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.05** [master:31.04] Measure warm prefill TPS — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.06** [master:17.04] Forward generation request — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.07** [master:18.04] Track per-agent conversation — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.08** [master:19.04] Verify conditional breakpoint handling — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.09** [master:20.04] Write stdin reliably — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.10** [master:21.04] Expose DOM title — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.11** [master:22.04] Reject stale screenshot — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.12** [master:23.04] Expose configuration surface — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.13** [master:16.01] Bind loopback server lifecycle — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.14** [master:31.01] Record model loading cold time — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W150.15** [master:17.01] Discover local provider endpoint — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 151 / kicker — Cross-component completion / evidence (15 checks)

- [ ] **W151.01** [master:24.04] Preserve reconstruction metadata — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.02** [master:25.04] Implement CPU/device register abstraction — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.03** [master:26.04] Select REAPSELF package — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.04** [master:27.04] Bound patch allocation — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.05** [master:28.04] Normalize UTF-8 input — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.06** [master:29.04] Apply CLI precedence — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.07** [master:30.04] Compile independent C++17 tests — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.08** [master:07.05] Validate Q6_K scales and zero points — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.09** [master:08.05] Verify recurrent scan state — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.10** [master:09.05] Verify routing permutation — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.11** [master:10.05] Verify cumulative model lookup — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.12** [master:11.05] Bind KV buffers to owning device — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.13** [master:18.01] Validate tool schema — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.14** [master:19.01] Launch debug adapter process — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W151.15** [master:20.01] Create native child process — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 152 / kicker — Cross-component completion / evidence (15 checks)

- [ ] **W152.01** [master:12.05] Verify norm operations — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.02** [master:13.05] Test per-token KV append — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.03** [master:14.05] Verify token-to-byte decode — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.04** [master:15.05] Identify SSM/Mamba topology — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.05** [master:16.05] Stream valid SSE events — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.06** [master:31.05] Measure sustained decode TPS — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.07** [master:17.05] Receive streaming SSE — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.08** [master:18.05] Constrain tool recursion — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.09** [master:19.05] Step over — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.10** [master:20.05] Capture stdout — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.11** [master:21.05] Expose DOM body — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.12** [master:22.05] Preserve monitor geometry — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.13** [master:21.01] Load HTTPS site — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.14** [master:22.01] Capture fresh screen frame — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W152.15** [master:23.01] Locate canonical Sunshine implementation — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 153 / kicker — Cross-component completion / evidence (15 checks)

- [ ] **W153.01** [master:23.05] Start and stop engine safely — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.02** [master:24.05] Validate physical offsets — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.03** [master:25.05] Decode valid instructions — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.04** [master:26.05] Select ROM image — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.05** [master:27.05] Apply patch transactionally — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.06** [master:28.05] Handle punctuation and pauses — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.07** [master:29.05] Reject invalid GPU selection — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.08** [master:30.05] Register complete CTest suite — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.09** [master:07.06] Compare Vulkan GEMV output to scalar CPU — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.10** [master:08.06] Handle state reset on new request — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.11** [master:09.06] Implement bounded dispatch batching — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.12** [master:10.06] Verify bitstream termination — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.13** [master:24.01] Version ROM format — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.14** [master:25.01] Define supported emulated targets — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W153.15** [master:26.01] Select GGUF path — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 154 / kicker — Cross-component completion / evidence (15 checks)

- [ ] **W154.01** [master:11.06] Synchronize cross-device transfers — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.02** [master:12.06] Verify attention score and softmax — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.03** [master:13.06] Test attention over cached keys — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.04** [master:14.06] Handle split UTF-8 sequences — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.05** [master:15.06] Validate tensor-name mapping — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.06** [master:16.06] Handle cancellation/disconnect — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.07** [master:31.06] Record RAM/VRAM peak — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.08** [master:17.06] Handle empty chunks — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.09** [master:18.06] Capture stdout/stderr separately — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.10** [master:19.06] Step into — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.11** [master:20.06] Capture stderr — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.12** [master:21.06] Implement limited JS bridge — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.13** [master:27.01] Resolve original tensor by model SHA — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.14** [master:28.01] Initialize native TTS backend — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W154.15** [master:29.01] Define config schema/version — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 155 / kicker — Cross-component completion / evidence (15 checks)

- [ ] **W155.01** [master:22.06] Calibrate DPI scaling — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.02** [master:23.06] Validate capture/display pipeline — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.03** [master:24.06] Verify ROM manifest checksum — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.04** [master:25.06] Trap invalid instructions — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.05** [master:26.06] Validate container metadata — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.06** [master:27.06] Rollback after read failure — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.07** [master:28.06] Stream synthesized samples — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.08** [master:29.06] Validate model paths — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.09** [master:30.06] Retain JUnit and failure logs — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.10** [master:07.07] Bound shader dispatch dimensions — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.11** [master:08.07] Reject state dimension overflow — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.12** [master:09.07] Synchronize expert output reduction — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.13** [master:30.01] Record branch head SHA — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.14** [master:07.02] Verify PCI and vendor identity — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W155.15** [master:08.02] Map input projection tensor shapes — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 156 / kicker — Cross-component completion / evidence (15 checks)

- [ ] **W156.01** [master:10.07] Validate GPU block offsets — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.02** [master:11.07] Track command-buffer ownership — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.03** [master:12.07] Verify RoPE positions — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.04** [master:13.07] Test cache layout across GQA heads — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.05** [master:14.07] Reject invalid continuation bytes — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.06** [master:15.07] Validate head count and GQA factors — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.07** [master:16.07] Enforce concurrent request admission — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.08** [master:31.07] Record GPU submissions per token — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.09** [master:17.07] Handle malformed JSON chunks — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.10** [master:18.07] Return exact process exit code — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.11** [master:19.07] Step out — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.12** [master:20.07] Report exact exit code — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.13** [master:09.02] Compare router top-k indices — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.14** [master:10.02] Validate Fenwick update arithmetic — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W156.15** [master:11.02] Assign layers by available VRAM — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 157 / kicker — Cross-component completion / evidence (15 checks)

- [ ] **W157.01** [master:21.07] Prevent cross-origin leakage — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.02** [master:22.07] Support multi-monitor coordinates — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.03** [master:23.07] Validate input routing — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.04** [master:24.07] Reject corrupt ROM input — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.05** [master:25.07] Validate resource bounds — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.06** [master:26.07] Validate tokenizer compatibility — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.07** [master:27.07] Reconstruct immutable base — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.08** [master:28.07] Cancel synthesis — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.09** [master:29.07] Validate server endpoints — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.10** [master:30.07] Enumerate linked native symbols — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.11** [master:07.08] Reject zero-size dispatch — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.12** [master:08.08] Support chunked prefill — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.13** [master:12.02] Validate Q4_K unpacking — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.14** [master:13.02] Reject overflow at max position — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W157.15** [master:14.02] Validate vocabulary size — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 158 / kicker — Cross-component completion / evidence (15 checks)

- [ ] **W158.01** [master:09.08] Recover from injected device loss — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.02** [master:10.08] Reject truncated block transfer — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.03** [master:11.08] Test draft/target split — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.04** [master:12.08] Verify MoE router and expert GEMV — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.05** [master:13.08] Handle cancellation cleanup — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.06** [master:14.08] Handle cancellation mid-codepoint — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.07** [master:15.08] Validate layer index bounds — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.08** [master:16.08] Reject oversized payloads — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.09** [master:31.08] Measure cache hit ratio — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.10** [master:17.08] Cancel in-flight request — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.11** [master:18.08] Apply tool-call timeout — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.12** [master:15.02] Identify Llama/Qwen attention — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.13** [master:16.02] Implement model listing — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.14** [master:17.02] Validate model listing schema — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W158.15** [master:18.02] Check tool permission policy — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 159 / kicker — Cross-component completion / evidence (15 checks)

- [ ] **W159.01** [master:19.08] Pause and continue — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.02** [master:20.08] Support Unicode output — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.03** [master:21.08] Cancel navigation — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.04** [master:22.08] Connect actual vision model — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.05** [master:23.08] Constrain network exposure — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.06** [master:24.08] Support stream-only ROM loader — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.07** [master:25.08] Test deterministic execution — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.08** [master:26.08] Determine architecture — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.09** [master:27.08] Avoid patch ordering drift — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.10** [master:28.08] Reject empty text — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.11** [master:29.08] Migrate old configuration — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.12** [master:19.02] Attach when advertised — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.13** [master:20.02] Apply requested cwd — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.14** [master:21.02] Handle certificate errors — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W159.15** [master:22.02] Authenticate capture session — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Batch 160 / kicker — Cross-component completion / evidence (15 checks)

- [ ] **W160.01** [master:30.08] Identify reachable no-op stubs — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.02** [master:07.09] Test 5632-to-32000 lm_head geometry — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.03** [master:08.09] Support token-by-token decode — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.04** [master:09.09] Quarantine only failing GPU — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.05** [master:10.09] Handle GPU decoder cancellation — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.06** [master:11.09] Test device-specific quarantine — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.07** [master:12.09] Verify SSM state updates — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.08** [master:13.09] Handle unload/reload cleanup — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.09** [master:14.09] Apply EOS and stop sequences — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.10** [master:15.09] Validate FFN dimensions — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.11** [master:16.09] Bound worker threads — CARRY-IN; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.12** [master:23.02] Identify build target — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.13** [master:24.02] Bind source model SHA — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.14** [master:25.02] Load canonical emulator implementation — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact
- [ ] **W160.15** [master:26.02] Enumerate GGUF shards — RECHECK; evidence: exact source SHA, named native test and applicable GPU/Win32 artifact

## Still required beyond this execution rotation

- **165/465 master requirements are not scheduled in this specific wave**; all are present in the pinned PR #211 anchor, making the two-wave union all 465.
- Beaconism must independently satisfy BEA-01 through BEA-48, including device fences, cancellation, retired leases and physical VRAM/RAM high-water marks.
- Deep2 must pass per-op CPU/native logits and complete SSM/GQA/MLA/MoE GPU parity. A newly corrected tokenizer/EOS or MoE top-K decision is not full inference.
- REAPSELF must prove package-only and byte-exact GPU entropy parity, with no lease aliasing or fake device PASS.
- The original `STARTUP.ps1` must spawn an actual Win32 IDE process/window on a real desktop, exit cleanly and match the exact shipped PE SHA.
- Release authority requires a frozen shipping SHA, zero reachable success stubs, clean native build, all CTest, dual AMD hardware soak, documented dependencies/installation and independently verified artifacts.

**Review before merge:** PR #211 versus #212 B121–140 conflict; current Deep2/launcher/Beaconism/runtime PR overlap; existing default `main` is not source-equivalent to the closure branch.
