# RawrXD Wave 27 — B261–B280 (10 primary + 10 kicker, 15 each)

**SCHEDULED / UNVERIFIED.** These 300 entries reference 300 distinct existing requirements from the canonical 465-target master. They are **not 300 newly implemented functions** and do not add requirements to the master backlog. All remain unchecked until an immutable source SHA, executed command and result, and any real GUI/GPU receipt have been recorded. `PROMOTE=0`, `CERTIFIED=0`.

**Method:** Five rotating family ledgers per batch, three canonical targets per family (3/15). B261 starts REAPSELF, Deep2, Beaconism, original architecture and expanded IDE; B262 begins with production release. All 31 canonical families are covered. A deterministic requirement rotation selects criteria 04–06 for initial families and additional criteria 07–15 for later passes; all IDs are unique inside B261–B280.

**No concurrent overwrite:** This wave was branched from `2827d86298c7b6a283bb3f3e9da2e726eb472249`; reconcile PRs #151/#218 (Deep2), #230/#231/#235/#239/#240 (launcher), and all other open technical changes by exact head SHA. Never force push. Synthetic tests and checklists cannot certify physical AMD GPU execution.

## Primary B261 — 15 exact-source acceptance targets

- [ ] **B261.01** [01.04] Confirm DICTIONARY reference bounds — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.02** [01.05] Confirm BITPACK and DELTA parity — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.03** [01.06] Confirm RLE and LZ parity — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.04** [02.04] Verify Q4_K lm_head GEMV parity — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.05** [02.05] Verify Q6_K dequant/GEMV parity — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.06** [02.06] Verify MXFP4 router/expert parity — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.07** [03.04] Preserve pinned residency through eviction — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.08** [03.05] Bound prefetch queue and cancellation — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.09** [03.06] Drain shutdown futures before destruction — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.10** [04.04] Check patch toggle and removal rollback — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.11** [04.05] Bound base-plus-patch-plus-staging memory — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.12** [04.06] Resolve real native backend entrypoints — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.13** [05.04] Recover UTF-8 and unsaved document sessions — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.14** [05.05] Test canonical GUI launcher from clean checkout — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B261.15** [05.06] Run Win32 terminal lifecycle smoke — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Primary B262 — 15 exact-source acceptance targets

- [ ] **B262.01** [06.04] Check artifact length, checksum and mutation — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.02** [06.05] Preserve failed-job logs — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.03** [06.06] Generate CTest JUnit artifacts — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.04** [07.04] Verify Q4_K block-wise dot products — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.05** [07.05] Validate Q6_K scales and zero points — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.06** [07.06] Compare Vulkan GEMV output to scalar CPU — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.07** [08.04] Verify convolution padding boundaries — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.08** [08.05] Verify recurrent scan state — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.09** [08.06] Handle state reset on new request — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.10** [09.04] Implement safe expert GEMV dispatch — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.11** [09.05] Verify routing permutation — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.12** [09.06] Implement bounded dispatch batching — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.13** [10.04] Verify initial range-code bytes — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.14** [10.05] Verify cumulative model lookup — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B262.15** [10.06] Verify bitstream termination — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Primary B263 — 15 exact-source acceptance targets

- [ ] **B263.01** [11.04] Avoid duplicate tensor uploads — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.02** [11.05] Bind KV buffers to owning device — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.03** [11.06] Synchronize cross-device transfers — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.04** [12.04] Validate MXFP4 decoding — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.05** [12.05] Verify norm operations — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.06** [12.06] Verify attention score and softmax — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.07** [13.04] Validate prefill-to-decode handoff — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.08** [13.05] Test per-token KV append — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.09** [13.06] Test attention over cached keys — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.10** [14.04] Handle Harmony and plain templates — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.11** [14.05] Verify token-to-byte decode — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.12** [14.06] Handle split UTF-8 sequences — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.13** [15.04] Identify GPT-OSS MoE — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.14** [15.05] Identify SSM/Mamba topology — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B263.15** [15.06] Validate tensor-name mapping — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Primary B264 — 15 exact-source acceptance targets

- [ ] **B264.01** [16.04] Validate chat template selection — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.02** [16.05] Stream valid SSE events — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.03** [16.06] Handle cancellation/disconnect — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.04** [17.04] Forward generation request — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.05** [17.05] Receive streaming SSE — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.06** [17.06] Handle empty chunks — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.07** [18.04] Track per-agent conversation — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.08** [18.05] Constrain tool recursion — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.09** [18.06] Capture stdout/stderr separately — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.10** [19.04] Verify conditional breakpoint handling — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.11** [19.05] Step over — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.12** [19.06] Step into — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.13** [20.04] Write stdin reliably — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.14** [20.05] Capture stdout — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B264.15** [20.06] Capture stderr — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Primary B265 — 15 exact-source acceptance targets

- [ ] **B265.01** [21.04] Expose DOM title — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.02** [21.05] Expose DOM body — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.03** [21.06] Implement limited JS bridge — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.04** [22.04] Reject stale screenshot — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.05** [22.05] Preserve monitor geometry — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.06** [22.06] Calibrate DPI scaling — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.07** [23.04] Expose configuration surface — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.08** [23.05] Start and stop engine safely — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.09** [23.06] Validate capture/display pipeline — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.10** [24.04] Preserve reconstruction metadata — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.11** [24.05] Validate physical offsets — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.12** [24.06] Verify ROM manifest checksum — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.13** [25.04] Implement CPU/device register abstraction — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.14** [25.05] Decode valid instructions — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B265.15** [25.06] Trap invalid instructions — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Primary B266 — 15 exact-source acceptance targets

- [ ] **B266.01** [26.04] Select REAPSELF package — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.02** [26.05] Select ROM image — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.03** [26.06] Validate container metadata — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.04** [27.04] Bound patch allocation — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.05** [27.05] Apply patch transactionally — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.06** [27.06] Rollback after read failure — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.07** [28.04] Normalize UTF-8 input — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.08** [28.05] Handle punctuation and pauses — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.09** [28.06] Stream synthesized samples — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.10** [29.04] Apply CLI precedence — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.11** [29.05] Reject invalid GPU selection — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.12** [29.06] Validate model paths — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.13** [30.04] Compile independent C++17 tests — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.14** [30.05] Register complete CTest suite — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B266.15** [30.06] Retain JUnit and failure logs — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Primary B267 — 15 exact-source acceptance targets

- [ ] **B267.01** [31.04] Measure warm prefill TPS — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.02** [31.05] Measure sustained decode TPS — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.03** [31.06] Record RAM/VRAM peak — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.04** [01.07] Prove range-entropy decoder exactness — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.05** [01.08] Verify GPU Fenwick decoder against CPU on every record — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.06** [01.09] Reject corrupt record before output publication — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.07** [02.07] Complete SSM causal convolution — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.08** [02.08] Complete SSM recurrent update — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.09** [02.09] Complete gated attention parity — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.10** [03.07] Verify reentrant observer callbacks — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.11** [03.08] Account RAM alignment and mapped bytes — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.12** [03.09] Account external GPU reservations — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.13** [04.07] Exclude archived linker stubs — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.14** [04.08] Validate model architecture metadata — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B267.15** [04.09] Connect canonical REAP ROM loader — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Primary B268 — 15 exact-source acceptance targets

- [ ] **B268.01** [05.07] Run DAP launch/step/stop smoke — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.02** [05.08] Verify browser HTTPS and DOM — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.03** [05.09] Verify workspace indexing and file search — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.04** [06.07] Build Win32 native Release cleanly — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.05** [06.08] Build Linux reference closure targets — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.06** [06.09] Detect unresolved symbols and no-op stubs — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.07** [07.07] Bound shader dispatch dimensions — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.08** [07.08] Reject zero-size dispatch — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.09** [07.09] Test 5632-to-32000 lm_head geometry — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.10** [08.07] Reject state dimension overflow — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.11** [08.08] Support chunked prefill — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.12** [08.09] Support token-by-token decode — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.13** [09.07] Synchronize expert output reduction — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.14** [09.08] Recover from injected device loss — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B268.15** [09.09] Quarantine only failing GPU — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Primary B269 — 15 exact-source acceptance targets

- [ ] **B269.01** [10.07] Validate GPU block offsets — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.02** [10.08] Reject truncated block transfer — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.03** [10.09] Handle GPU decoder cancellation — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.04** [11.07] Track command-buffer ownership — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.05** [11.08] Test draft/target split — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.06** [11.09] Test device-specific quarantine — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.07** [12.07] Verify RoPE positions — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.08** [12.08] Verify MoE router and expert GEMV — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.09** [12.09] Verify SSM state updates — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.10** [13.07] Test cache layout across GQA heads — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.11** [13.08] Handle cancellation cleanup — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.12** [13.09] Handle unload/reload cleanup — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.13** [14.07] Reject invalid continuation bytes — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.14** [14.08] Handle cancellation mid-codepoint — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B269.15** [14.09] Apply EOS and stop sequences — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Primary B270 — 15 exact-source acceptance targets

- [ ] **B270.01** [15.07] Validate head count and GQA factors — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.02** [15.08] Validate layer index bounds — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.03** [15.09] Validate FFN dimensions — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.04** [16.07] Enforce concurrent request admission — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.05** [16.08] Reject oversized payloads — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.06** [16.09] Bound worker threads — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.07** [17.07] Handle malformed JSON chunks — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.08** [17.08] Cancel in-flight request — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.09** [17.09] Reconnect after transport loss — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.10** [18.07] Return exact process exit code — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.11** [18.08] Apply tool-call timeout — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.12** [18.09] Cancel spawned commands — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.13** [19.07] Step out — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.14** [19.08] Pause and continue — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B270.15** [19.09] Inspect stack frames — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Kicker B271 — 15 exact-source acceptance targets

- [ ] **B271.01** [20.07] Report exact exit code — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.02** [20.08] Support Unicode output — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.03** [20.09] Cancel active command — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.04** [21.07] Prevent cross-origin leakage — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.05** [21.08] Cancel navigation — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.06** [21.09] Handle offline mode — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.07** [22.07] Support multi-monitor coordinates — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.08** [22.08] Connect actual vision model — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.09** [22.09] Generate structured observation — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.10** [23.07] Validate input routing — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.11** [23.08] Constrain network exposure — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.12** [23.09] Authenticate sessions — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.13** [24.07] Reject corrupt ROM input — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.14** [24.08] Support stream-only ROM loader — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B271.15** [24.09] Map ROM architecture — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Kicker B272 — 15 exact-source acceptance targets

- [ ] **B272.01** [25.07] Validate resource bounds — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.02** [25.08] Test deterministic execution — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.03** [25.09] Expose step/run/pause API — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.04** [26.07] Validate tokenizer compatibility — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.05** [26.08] Determine architecture — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.06** [26.09] Choose CPU/Vulkan backend — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.07** [27.07] Reconstruct immutable base — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.08** [27.08] Avoid patch ordering drift — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.09** [27.09] Invalidate CPU cache — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.10** [28.07] Cancel synthesis — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.11** [28.08] Reject empty text — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.12** [28.09] Handle lost output device — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.13** [29.07] Validate server endpoints — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.14** [29.08] Migrate old configuration — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B272.15** [29.09] Inventory Carmilla cipher algorithm — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Kicker B273 — 15 exact-source acceptance targets

- [ ] **B273.01** [30.07] Enumerate linked native symbols — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.02** [30.08] Identify reachable no-op stubs — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.03** [30.09] Replace production placeholders — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.04** [31.07] Record GPU submissions per token — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.05** [31.08] Measure cache hit ratio — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.06** [31.09] Measure reconstruction throughput — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.07** [01.10] Bound transient scratch workspace — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.08** [01.11] Enforce host-only Beaconism admission in memoryless mode — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.09** [01.12] Release generation-qualified reservations on every exit — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.10** [02.10] Enable safe native Vulkan MoE routing — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.11** [02.11] Prove persistent KV read/write ownership — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.12** [02.12] Verify multistep prefill-to-decode parity — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.13** [03.10] Reject device-unsafe placement after quarantine — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.14** [03.11] Recover only drained device generations — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B273.15** [03.12] Track cross-GPU ownership and transfers — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Kicker B274 — 15 exact-source acceptance targets

- [ ] **B274.01** [04.10] Connect native emulator execution — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.02** [04.11] Verify MASM symbol ownership — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.03** [04.12] Connect GPU tensor consumption — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.04** [05.10] Verify model selector and backend discovery — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.05** [05.11] Verify agent tool permissions and cancellation — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.06** [05.12] Connect Sunshine lifecycle to IDE — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.07** [06.10] Build independently reproducible package — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.08** [06.11] Inventory shipping binary dependencies — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.09** [06.12] Capture dual-GPU hardware receipts — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.10** [07.10] Isolate first divergent reduction op — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.11** [07.11] Validate accumulator precision — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.12** [07.12] Test descriptor lifetime across dispatch — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.13** [08.10] Synchronize SSM buffers with KV path — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.14** [08.11] Compare CPU and GPU SSM outputs — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B274.15** [08.12] Test two concurrent SSM sessions — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Kicker B275 — 15 exact-source acceptance targets

- [ ] **B275.01** [09.10] Free stale command buffers — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.02** [09.11] Recompute state after fallback — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.03** [09.12] Test 24/128 expert reduction semantics — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.04** [10.10] Compare all entropy blocks to CPU — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.05** [10.11] Investigate historical 563/566 failures — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.06** [10.12] Prohibit silent CPU fallback in certified path — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.07** [11.10] Rebalance after device loss — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.08** [11.11] Verify single-GPU fallback quality — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.09** [11.12] Run concurrent agent decode — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.10** [12.10] Verify entropy decode reference — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.11** [12.11] Verify tokenizer encode/decode — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.12** [12.12] Measure thread scaling — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.13** [13.10] Verify truncated-context policy — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.14** [13.11] Verify dual-GPU KV owner — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B275.15** [13.12] Test 100K-token metadata bounds — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Kicker B276 — 15 exact-source acceptance targets

- [ ] **B276.01** [14.10] Prevent duplicate streamed bytes — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.02** [14.11] Verify server/client stream agreement — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.03** [14.12] Compare reference token IDs — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.04** [15.10] Reject unsupported metadata explicitly — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.05** [15.11] Load known reference prompts — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.06** [15.12] Compare CPU logits — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.07** [16.10] Provide model load/unload feedback — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.08** [16.11] Enforce authentication on exposed ports — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.09** [16.12] Validate tool-call responses — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.10** [17.10] Enforce timeout — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.11** [17.11] Prevent duplicate emitted tokens — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.12** [17.12] Expose provider health to UI — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.13** [18.10] Prevent stale result reuse — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.14** [18.11] Support workspace file operations — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B276.15** [18.12] Support browser and debugger tools — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Kicker B277 — 15 exact-source acceptance targets

- [ ] **B277.01** [19.10] Inspect variables and threads — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.02** [19.11] Capture debugger stdout/stderr — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.03** [19.12] Propagate target exit status — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.04** [20.10] Terminate orphan child — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.05** [20.11] Resize terminal viewport — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.06** [20.12] Select shell profile — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.07** [21.10] Dispose navigation callbacks — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.08** [21.11] Isolate browser sessions — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.09** [21.12] Invoke browser agent tool — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.10** [22.10] Plan bounded actions — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.11** [22.11] Validate mouse coordinates — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.12** [22.12] Validate keyboard action policy — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.13** [23.10] Handle reconnect — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.14** [23.11] Handle display resolution change — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B277.15** [23.12] Handle encoder failure — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Kicker B278 — 15 exact-source acceptance targets

- [ ] **B278.01** [24.10] Connect REAPSELF records — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.02** [24.11] Connect Deep2 runtime — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.03** [24.12] Support format migration — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.04** [25.10] Connect DAP debugger — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.05** [25.11] Connect IDE view — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.06** [25.12] Integrate ROM model loader — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.07** [26.10] Request residency admission — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.08** [26.11] Report progress — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.09** [26.12] Support cancellation — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.10** [27.10] Invalidate GPU residency — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.11** [27.11] Coordinate active requests — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.12** [27.12] Reject stale model identity — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.13** [28.10] Recover after TTS failure — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.14** [28.11] Release audio buffers — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B278.15** [28.12] Expose IDE UI control — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Kicker B279 — 15 exact-source acceptance targets

- [ ] **B279.01** [29.10] Verify nonce uniqueness — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.02** [29.11] Verify key lifecycle — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.03** [29.12] Reject tampered encrypted package — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.04** [30.10] Exclude archived reference objects — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.05** [30.11] Inventory runtime dependencies — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.06** [30.12] Build portable artifact — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.07** [31.10] Run R9700-only endurance — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.08** [31.11] Run RX7800XT-only endurance — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.09** [31.12] Run dual-GPU endurance — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.10** [01.13] Verify package identity and L2 checksums — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.11** [01.14] Connect device-resident reconstruction to consumers — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.12** [01.15] Produce reproducible standalone REAPSELF certificate — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.13** [02.13] Sustain dual-GPU decoding without fallback — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.14** [02.14] Measure decode TPS and memory at fixed SHA — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B279.15** [02.15] Issue R19/R20 native runtime acceptance receipts — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

## Kicker B280 — 15 exact-source acceptance targets

- [ ] **B280.01** [03.13] Prove no memoryless host-to-GPU spill — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.02** [03.14] Stress concurrent session acquire/release — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.03** [03.15] Certify live R9700/RX7800XT memory bounds — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.04** [04.13] Verify CPU/GPU architecture parity — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.05** [04.14] Test source-independent runtime reload — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.06** [04.15] Produce original architecture runtime certificate — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.07** [05.13] Connect ScreenPilot vision inference — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.08** [05.14] Run repeated IDE cold-start and shutdown — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.09** [05.15] Certify editor+AI+agent E2E workflow — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.10** [06.13] Perform clean-machine installer smoke — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.11** [06.14] Freeze signed release manifest and hashes — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.12** [06.15] Publish only after all mandatory gates PASS — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.13** [07.13] Test async fence completion — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.14** [07.14] Benchmark warm/cold GPU decode — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`
- [ ] **B280.15** [07.15] Publish Q4/Q6 GPU parity receipt — evidence: `source_sha:` / `command:` / `result:` / `hardware_receipt:`

**Release rule:** All 300 remain unverified. Hardware authority requires independent R9700/RX7800XT receipts; native GUI authority requires a real Windows window and process lifecycle. Keep deployment blocked until all mandatory release requirements pass.
