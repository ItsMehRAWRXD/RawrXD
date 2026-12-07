# RawrXD B181–B200: 10 primary + 10 kicker, 300 canonical acceptance targets

**Status: SCHEDULED / UNVERIFIED.** Entries are unchanged acceptance requirements from the existing [465-target master](./31_batch_465_target_ledger_20261207.md), not 300 new implementations or additive unique requirements. Each check stays unchecked until a source SHA, executed command, result, and physical GPU/GUI receipt (when applicable) are recorded. PROMOTE=0.

**Distribution:** Each batch contains exactly five ledger families × three requirements (3/15). B181 prioritizes REAPSELF, Deep2, Beaconism, original architecture and expanded IDE. B182 begins with production release. All 31 canonical families are rotated. Requirements 04–12 are selected per family; families 01–07 also receive 13–15. Previously scheduled first-three tasks remain mandatory in the master ledger.

**Concurrent-work policy:** Never force-push or overwrite `codex/reap-production-closure`, Deep2 PR #218, launcher PRs #230/#231, or competing B161–B180 PRs #227/#229. Reconcile by exact commit and semantic diff. PR source/tests are not hardware certification.

## Primary B181 — 15 acceptance checks

- [ ] **B181.01** [01.04] Confirm DICTIONARY reference bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.02** [01.05] Confirm BITPACK and DELTA parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.03** [01.06] Confirm RLE and LZ parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.04** [02.04] Verify Q4_K lm_head GEMV parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.05** [02.05] Verify Q6_K dequant/GEMV parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.06** [02.06] Verify MXFP4 router/expert parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.07** [03.04] Preserve pinned residency through eviction — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.08** [03.05] Bound prefetch queue and cancellation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.09** [03.06] Drain shutdown futures before destruction — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.10** [04.04] Check patch toggle and removal rollback — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.11** [04.05] Bound base-plus-patch-plus-staging memory — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.12** [04.06] Resolve real native backend entrypoints — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.13** [05.04] Recover UTF-8 and unsaved document sessions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.14** [05.05] Test canonical GUI launcher from clean checkout — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B181.15** [05.06] Run Win32 terminal lifecycle smoke — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B182 — 15 acceptance checks

- [ ] **B182.01** [06.04] Check artifact length, checksum and mutation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.02** [06.05] Preserve failed-job logs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.03** [06.06] Generate CTest JUnit artifacts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.04** [07.04] Verify Q4_K block-wise dot products — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.05** [07.05] Validate Q6_K scales and zero points — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.06** [07.06] Compare Vulkan GEMV output to scalar CPU — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.07** [08.04] Verify convolution padding boundaries — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.08** [08.05] Verify recurrent scan state — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.09** [08.06] Handle state reset on new request — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.10** [09.04] Implement safe expert GEMV dispatch — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.11** [09.05] Verify routing permutation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.12** [09.06] Implement bounded dispatch batching — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.13** [10.04] Verify initial range-code bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.14** [10.05] Verify cumulative model lookup — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B182.15** [10.06] Verify bitstream termination — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B183 — 15 acceptance checks

- [ ] **B183.01** [11.04] Avoid duplicate tensor uploads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.02** [11.05] Bind KV buffers to owning device — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.03** [11.06] Synchronize cross-device transfers — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.04** [12.04] Validate MXFP4 decoding — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.05** [12.05] Verify norm operations — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.06** [12.06] Verify attention score and softmax — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.07** [13.04] Validate prefill-to-decode handoff — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.08** [13.05] Test per-token KV append — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.09** [13.06] Test attention over cached keys — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.10** [14.04] Handle Harmony and plain templates — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.11** [14.05] Verify token-to-byte decode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.12** [14.06] Handle split UTF-8 sequences — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.13** [15.04] Identify GPT-OSS MoE — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.14** [15.05] Identify SSM/Mamba topology — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B183.15** [15.06] Validate tensor-name mapping — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B184 — 15 acceptance checks

- [ ] **B184.01** [16.04] Validate chat template selection — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.02** [16.05] Stream valid SSE events — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.03** [16.06] Handle cancellation/disconnect — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.04** [17.04] Forward generation request — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.05** [17.05] Receive streaming SSE — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.06** [17.06] Handle empty chunks — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.07** [18.04] Track per-agent conversation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.08** [18.05] Constrain tool recursion — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.09** [18.06] Capture stdout/stderr separately — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.10** [19.04] Verify conditional breakpoint handling — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.11** [19.05] Step over — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.12** [19.06] Step into — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.13** [20.04] Write stdin reliably — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.14** [20.05] Capture stdout — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B184.15** [20.06] Capture stderr — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B185 — 15 acceptance checks

- [ ] **B185.01** [21.04] Expose DOM title — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.02** [21.05] Expose DOM body — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.03** [21.06] Implement limited JS bridge — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.04** [22.04] Reject stale screenshot — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.05** [22.05] Preserve monitor geometry — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.06** [22.06] Calibrate DPI scaling — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.07** [23.04] Expose configuration surface — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.08** [23.05] Start and stop engine safely — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.09** [23.06] Validate capture/display pipeline — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.10** [24.04] Preserve reconstruction metadata — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.11** [24.05] Validate physical offsets — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.12** [24.06] Verify ROM manifest checksum — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.13** [25.04] Implement CPU/device register abstraction — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.14** [25.05] Decode valid instructions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B185.15** [25.06] Trap invalid instructions — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B186 — 15 acceptance checks

- [ ] **B186.01** [26.04] Select REAPSELF package — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.02** [26.05] Select ROM image — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.03** [26.06] Validate container metadata — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.04** [27.04] Bound patch allocation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.05** [27.05] Apply patch transactionally — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.06** [27.06] Rollback after read failure — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.07** [28.04] Normalize UTF-8 input — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.08** [28.05] Handle punctuation and pauses — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.09** [28.06] Stream synthesized samples — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.10** [29.04] Apply CLI precedence — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.11** [29.05] Reject invalid GPU selection — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.12** [29.06] Validate model paths — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.13** [30.04] Compile independent C++17 tests — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.14** [30.05] Register complete CTest suite — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B186.15** [30.06] Retain JUnit and failure logs — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B187 — 15 acceptance checks

- [ ] **B187.01** [31.04] Measure warm prefill TPS — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.02** [31.05] Measure sustained decode TPS — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.03** [31.06] Record RAM/VRAM peak — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.04** [01.07] Prove range-entropy decoder exactness — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.05** [01.08] Verify GPU Fenwick decoder against CPU on every record — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.06** [01.09] Reject corrupt record before output publication — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.07** [02.07] Complete SSM causal convolution — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.08** [02.08] Complete SSM recurrent update — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.09** [02.09] Complete gated attention parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.10** [03.07] Verify reentrant observer callbacks — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.11** [03.08] Account RAM alignment and mapped bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.12** [03.09] Account external GPU reservations — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.13** [04.07] Exclude archived linker stubs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.14** [04.08] Validate model architecture metadata — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B187.15** [04.09] Connect canonical REAP ROM loader — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B188 — 15 acceptance checks

- [ ] **B188.01** [05.07] Run DAP launch/step/stop smoke — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.02** [05.08] Verify browser HTTPS and DOM — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.03** [05.09] Verify workspace indexing and file search — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.04** [06.07] Build Win32 native Release cleanly — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.05** [06.08] Build Linux reference closure targets — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.06** [06.09] Detect unresolved symbols and no-op stubs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.07** [07.07] Bound shader dispatch dimensions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.08** [07.08] Reject zero-size dispatch — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.09** [07.09] Test 5632-to-32000 lm_head geometry — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.10** [08.07] Reject state dimension overflow — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.11** [08.08] Support chunked prefill — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.12** [08.09] Support token-by-token decode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.13** [09.07] Synchronize expert output reduction — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.14** [09.08] Recover from injected device loss — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B188.15** [09.09] Quarantine only failing GPU — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B189 — 15 acceptance checks

- [ ] **B189.01** [10.07] Validate GPU block offsets — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.02** [10.08] Reject truncated block transfer — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.03** [10.09] Handle GPU decoder cancellation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.04** [11.07] Track command-buffer ownership — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.05** [11.08] Test draft/target split — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.06** [11.09] Test device-specific quarantine — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.07** [12.07] Verify RoPE positions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.08** [12.08] Verify MoE router and expert GEMV — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.09** [12.09] Verify SSM state updates — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.10** [13.07] Test cache layout across GQA heads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.11** [13.08] Handle cancellation cleanup — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.12** [13.09] Handle unload/reload cleanup — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.13** [14.07] Reject invalid continuation bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.14** [14.08] Handle cancellation mid-codepoint — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B189.15** [14.09] Apply EOS and stop sequences — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B190 — 15 acceptance checks

- [ ] **B190.01** [15.07] Validate head count and GQA factors — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.02** [15.08] Validate layer index bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.03** [15.09] Validate FFN dimensions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.04** [16.07] Enforce concurrent request admission — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.05** [16.08] Reject oversized payloads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.06** [16.09] Bound worker threads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.07** [17.07] Handle malformed JSON chunks — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.08** [17.08] Cancel in-flight request — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.09** [17.09] Reconnect after transport loss — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.10** [18.07] Return exact process exit code — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.11** [18.08] Apply tool-call timeout — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.12** [18.09] Cancel spawned commands — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.13** [19.07] Step out — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.14** [19.08] Pause and continue — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B190.15** [19.09] Inspect stack frames — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B191 — 15 acceptance checks

- [ ] **B191.01** [20.07] Report exact exit code — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.02** [20.08] Support Unicode output — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.03** [20.09] Cancel active command — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.04** [21.07] Prevent cross-origin leakage — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.05** [21.08] Cancel navigation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.06** [21.09] Handle offline mode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.07** [22.07] Support multi-monitor coordinates — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.08** [22.08] Connect actual vision model — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.09** [22.09] Generate structured observation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.10** [23.07] Validate input routing — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.11** [23.08] Constrain network exposure — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.12** [23.09] Authenticate sessions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.13** [24.07] Reject corrupt ROM input — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.14** [24.08] Support stream-only ROM loader — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B191.15** [24.09] Map ROM architecture — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B192 — 15 acceptance checks

- [ ] **B192.01** [25.07] Validate resource bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.02** [25.08] Test deterministic execution — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.03** [25.09] Expose step/run/pause API — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.04** [26.07] Validate tokenizer compatibility — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.05** [26.08] Determine architecture — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.06** [26.09] Choose CPU/Vulkan backend — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.07** [27.07] Reconstruct immutable base — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.08** [27.08] Avoid patch ordering drift — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.09** [27.09] Invalidate CPU cache — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.10** [28.07] Cancel synthesis — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.11** [28.08] Reject empty text — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.12** [28.09] Handle lost output device — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.13** [29.07] Validate server endpoints — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.14** [29.08] Migrate old configuration — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B192.15** [29.09] Inventory Carmilla cipher algorithm — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B193 — 15 acceptance checks

- [ ] **B193.01** [30.07] Enumerate linked native symbols — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.02** [30.08] Identify reachable no-op stubs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.03** [30.09] Replace production placeholders — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.04** [31.07] Record GPU submissions per token — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.05** [31.08] Measure cache hit ratio — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.06** [31.09] Measure reconstruction throughput — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.07** [01.10] Bound transient scratch workspace — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.08** [01.11] Enforce host-only Beaconism admission in memoryless mode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.09** [01.12] Release generation-qualified reservations on every exit — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.10** [02.10] Enable safe native Vulkan MoE routing — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.11** [02.11] Prove persistent KV read/write ownership — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.12** [02.12] Verify multistep prefill-to-decode parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.13** [03.10] Reject device-unsafe placement after quarantine — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.14** [03.11] Recover only drained device generations — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B193.15** [03.12] Track cross-GPU ownership and transfers — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B194 — 15 acceptance checks

- [ ] **B194.01** [04.10] Connect native emulator execution — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.02** [04.11] Verify MASM symbol ownership — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.03** [04.12] Connect GPU tensor consumption — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.04** [05.10] Verify model selector and backend discovery — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.05** [05.11] Verify agent tool permissions and cancellation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.06** [05.12] Connect Sunshine lifecycle to IDE — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.07** [06.10] Build independently reproducible package — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.08** [06.11] Inventory shipping binary dependencies — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.09** [06.12] Capture dual-GPU hardware receipts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.10** [07.10] Isolate first divergent reduction op — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.11** [07.11] Validate accumulator precision — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.12** [07.12] Test descriptor lifetime across dispatch — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.13** [08.10] Synchronize SSM buffers with KV path — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.14** [08.11] Compare CPU and GPU SSM outputs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B194.15** [08.12] Test two concurrent SSM sessions — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B195 — 15 acceptance checks

- [ ] **B195.01** [09.10] Free stale command buffers — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.02** [09.11] Recompute state after fallback — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.03** [09.12] Test 24/128 expert reduction semantics — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.04** [10.10] Compare all entropy blocks to CPU — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.05** [10.11] Investigate historical 563/566 failures — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.06** [10.12] Prohibit silent CPU fallback in certified path — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.07** [11.10] Rebalance after device loss — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.08** [11.11] Verify single-GPU fallback quality — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.09** [11.12] Run concurrent agent decode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.10** [12.10] Verify entropy decode reference — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.11** [12.11] Verify tokenizer encode/decode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.12** [12.12] Measure thread scaling — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.13** [13.10] Verify truncated-context policy — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.14** [13.11] Verify dual-GPU KV owner — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B195.15** [13.12] Test 100K-token metadata bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B196 — 15 acceptance checks

- [ ] **B196.01** [14.10] Prevent duplicate streamed bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.02** [14.11] Verify server/client stream agreement — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.03** [14.12] Compare reference token IDs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.04** [15.10] Reject unsupported metadata explicitly — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.05** [15.11] Load known reference prompts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.06** [15.12] Compare CPU logits — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.07** [16.10] Provide model load/unload feedback — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.08** [16.11] Enforce authentication on exposed ports — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.09** [16.12] Validate tool-call responses — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.10** [17.10] Enforce timeout — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.11** [17.11] Prevent duplicate emitted tokens — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.12** [17.12] Expose provider health to UI — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.13** [18.10] Prevent stale result reuse — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.14** [18.11] Support workspace file operations — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B196.15** [18.12] Support browser and debugger tools — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B197 — 15 acceptance checks

- [ ] **B197.01** [19.10] Inspect variables and threads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.02** [19.11] Capture debugger stdout/stderr — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.03** [19.12] Propagate target exit status — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.04** [20.10] Terminate orphan child — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.05** [20.11] Resize terminal viewport — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.06** [20.12] Select shell profile — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.07** [21.10] Dispose navigation callbacks — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.08** [21.11] Isolate browser sessions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.09** [21.12] Invoke browser agent tool — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.10** [22.10] Plan bounded actions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.11** [22.11] Validate mouse coordinates — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.12** [22.12] Validate keyboard action policy — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.13** [23.10] Handle reconnect — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.14** [23.11] Handle display resolution change — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B197.15** [23.12] Handle encoder failure — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B198 — 15 acceptance checks

- [ ] **B198.01** [24.10] Connect REAPSELF records — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.02** [24.11] Connect Deep2 runtime — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.03** [24.12] Support format migration — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.04** [25.10] Connect DAP debugger — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.05** [25.11] Connect IDE view — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.06** [25.12] Integrate ROM model loader — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.07** [26.10] Request residency admission — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.08** [26.11] Report progress — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.09** [26.12] Support cancellation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.10** [27.10] Invalidate GPU residency — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.11** [27.11] Coordinate active requests — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.12** [27.12] Reject stale model identity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.13** [28.10] Recover after TTS failure — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.14** [28.11] Release audio buffers — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B198.15** [28.12] Expose IDE UI control — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B199 — 15 acceptance checks

- [ ] **B199.01** [29.10] Verify nonce uniqueness — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.02** [29.11] Verify key lifecycle — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.03** [29.12] Reject tampered encrypted package — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.04** [30.10] Exclude archived reference objects — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.05** [30.11] Inventory runtime dependencies — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.06** [30.12] Build portable artifact — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.07** [31.10] Run R9700-only endurance — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.08** [31.11] Run RX7800XT-only endurance — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.09** [31.12] Run dual-GPU endurance — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.10** [01.13] Verify package identity and L2 checksums — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.11** [01.14] Connect device-resident reconstruction to consumers — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.12** [01.15] Produce reproducible standalone REAPSELF certificate — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.13** [02.13] Sustain dual-GPU decoding without fallback — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.14** [02.14] Measure decode TPS and memory at fixed SHA — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B199.15** [02.15] Issue R19/R20 native runtime acceptance receipts — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B200 — 15 acceptance checks

- [ ] **B200.01** [03.13] Prove no memoryless host-to-GPU spill — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.02** [03.14] Stress concurrent session acquire/release — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.03** [03.15] Certify live R9700/RX7800XT memory bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.04** [04.13] Verify CPU/GPU architecture parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.05** [04.14] Test source-independent runtime reload — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.06** [04.15] Produce original architecture runtime certificate — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.07** [05.13] Connect ScreenPilot vision inference — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.08** [05.14] Run repeated IDE cold-start and shutdown — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.09** [05.15] Certify editor+AI+agent E2E workflow — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.10** [06.13] Perform clean-machine installer smoke — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.11** [06.14] Freeze signed release manifest and hashes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.12** [06.15] Publish only after all mandatory gates PASS — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.13** [07.13] Test async fence completion — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.14** [07.14] Benchmark warm/cold GPU decode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B200.15** [07.15] Publish Q4/Q6 GPU parity receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`

**Inventory:** 20 × 15 = 300 distinct in-wave canonical references; not additional global requirements. 31/31 master families covered. No checked acceptance receipts.
