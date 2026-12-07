# RawrXD Wave 26 — B241–B260 (10 primary + 10 kicker × 15)

**SCHEDULED / UNVERIFIED.** 300 planned acceptance checks, **NOT 300 implemented features**, not new requirements beyond the 465-target canonical ledger. No check passes without exact source SHA, executed test command and result, and an independent hardware/GUI receipt where relevant. `PROMOTE=0`, `CERTIFIED=0`.

**Selection:** 31 canonical subsystem ledger families, five per batch, three checks per family. The first five families (REAPSELF, Deep2, Beaconism, Original Architecture, Expanded IDE) get three tasks each in B241; Production Release begins B242. This rotation covers tasks 07–15, and then 01–03 for its first seven families. All targets remain unchecked.

**Conflict safety:** Source branch isolated from `codex/reap-production-closure` at `2827d86298c7b6a283bb3f3e9da2e726eb472249`. Coordinate #151/#218 Deep2 and #230/#231/#235/#239/#240 launcher source; do not force push or conflate synthetic parity with physical GPU test.

## Primary B241 — 15 acceptance checks

- [ ] **B241.01** [01.07] Prove range-entropy decoder exactness — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.02** [01.08] Verify GPU Fenwick decoder against CPU on every record — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.03** [01.09] Reject corrupt record before output publication — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.04** [02.07] Complete SSM causal convolution — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.05** [02.08] Complete SSM recurrent update — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.06** [02.09] Complete gated attention parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.07** [03.07] Verify reentrant observer callbacks — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.08** [03.08] Account RAM alignment and mapped bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.09** [03.09] Account external GPU reservations — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.10** [04.07] Exclude archived linker stubs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.11** [04.08] Validate model architecture metadata — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.12** [04.09] Connect canonical REAP ROM loader — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.13** [05.07] Run DAP launch/step/stop smoke — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.14** [05.08] Verify browser HTTPS and DOM — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B241.15** [05.09] Verify workspace indexing and file search — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B242 — 15 acceptance checks

- [ ] **B242.01** [06.07] Build Win32 native Release cleanly — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.02** [06.08] Build Linux reference closure targets — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.03** [06.09] Detect unresolved symbols and no-op stubs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.04** [07.07] Bound shader dispatch dimensions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.05** [07.08] Reject zero-size dispatch — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.06** [07.09] Test 5632-to-32000 lm_head geometry — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.07** [08.07] Reject state dimension overflow — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.08** [08.08] Support chunked prefill — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.09** [08.09] Support token-by-token decode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.10** [09.07] Synchronize expert output reduction — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.11** [09.08] Recover from injected device loss — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.12** [09.09] Quarantine only failing GPU — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.13** [10.07] Validate GPU block offsets — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.14** [10.08] Reject truncated block transfer — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B242.15** [10.09] Handle GPU decoder cancellation — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B243 — 15 acceptance checks

- [ ] **B243.01** [11.07] Track command-buffer ownership — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.02** [11.08] Test draft/target split — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.03** [11.09] Test device-specific quarantine — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.04** [12.07] Verify RoPE positions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.05** [12.08] Verify MoE router and expert GEMV — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.06** [12.09] Verify SSM state updates — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.07** [13.07] Test cache layout across GQA heads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.08** [13.08] Handle cancellation cleanup — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.09** [13.09] Handle unload/reload cleanup — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.10** [14.07] Reject invalid continuation bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.11** [14.08] Handle cancellation mid-codepoint — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.12** [14.09] Apply EOS and stop sequences — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.13** [15.07] Validate head count and GQA factors — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.14** [15.08] Validate layer index bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B243.15** [15.09] Validate FFN dimensions — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B244 — 15 acceptance checks

- [ ] **B244.01** [16.07] Enforce concurrent request admission — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.02** [16.08] Reject oversized payloads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.03** [16.09] Bound worker threads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.04** [17.07] Handle malformed JSON chunks — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.05** [17.08] Cancel in-flight request — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.06** [17.09] Reconnect after transport loss — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.07** [18.07] Return exact process exit code — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.08** [18.08] Apply tool-call timeout — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.09** [18.09] Cancel spawned commands — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.10** [19.07] Step out — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.11** [19.08] Pause and continue — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.12** [19.09] Inspect stack frames — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.13** [20.07] Report exact exit code — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.14** [20.08] Support Unicode output — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B244.15** [20.09] Cancel active command — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B245 — 15 acceptance checks

- [ ] **B245.01** [21.07] Prevent cross-origin leakage — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.02** [21.08] Cancel navigation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.03** [21.09] Handle offline mode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.04** [22.07] Support multi-monitor coordinates — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.05** [22.08] Connect actual vision model — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.06** [22.09] Generate structured observation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.07** [23.07] Validate input routing — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.08** [23.08] Constrain network exposure — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.09** [23.09] Authenticate sessions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.10** [24.07] Reject corrupt ROM input — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.11** [24.08] Support stream-only ROM loader — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.12** [24.09] Map ROM architecture — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.13** [25.07] Validate resource bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.14** [25.08] Test deterministic execution — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B245.15** [25.09] Expose step/run/pause API — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B246 — 15 acceptance checks

- [ ] **B246.01** [26.07] Validate tokenizer compatibility — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.02** [26.08] Determine architecture — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.03** [26.09] Choose CPU/Vulkan backend — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.04** [27.07] Reconstruct immutable base — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.05** [27.08] Avoid patch ordering drift — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.06** [27.09] Invalidate CPU cache — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.07** [28.07] Cancel synthesis — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.08** [28.08] Reject empty text — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.09** [28.09] Handle lost output device — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.10** [29.07] Validate server endpoints — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.11** [29.08] Migrate old configuration — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.12** [29.09] Inventory Carmilla cipher algorithm — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.13** [30.07] Enumerate linked native symbols — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.14** [30.08] Identify reachable no-op stubs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B246.15** [30.09] Replace production placeholders — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B247 — 15 acceptance checks

- [ ] **B247.01** [31.07] Record GPU submissions per token — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.02** [31.08] Measure cache hit ratio — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.03** [31.09] Measure reconstruction throughput — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.04** [01.10] Bound transient scratch workspace — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.05** [01.11] Enforce host-only Beaconism admission in memoryless mode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.06** [01.12] Release generation-qualified reservations on every exit — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.07** [02.10] Enable safe native Vulkan MoE routing — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.08** [02.11] Prove persistent KV read/write ownership — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.09** [02.12] Verify multistep prefill-to-decode parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.10** [03.10] Reject device-unsafe placement after quarantine — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.11** [03.11] Recover only drained device generations — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.12** [03.12] Track cross-GPU ownership and transfers — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.13** [04.10] Connect native emulator execution — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.14** [04.11] Verify MASM symbol ownership — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B247.15** [04.12] Connect GPU tensor consumption — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B248 — 15 acceptance checks

- [ ] **B248.01** [05.10] Verify model selector and backend discovery — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.02** [05.11] Verify agent tool permissions and cancellation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.03** [05.12] Connect Sunshine lifecycle to IDE — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.04** [06.10] Build independently reproducible package — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.05** [06.11] Inventory shipping binary dependencies — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.06** [06.12] Capture dual-GPU hardware receipts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.07** [07.10] Isolate first divergent reduction op — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.08** [07.11] Validate accumulator precision — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.09** [07.12] Test descriptor lifetime across dispatch — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.10** [08.10] Synchronize SSM buffers with KV path — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.11** [08.11] Compare CPU and GPU SSM outputs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.12** [08.12] Test two concurrent SSM sessions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.13** [09.10] Free stale command buffers — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.14** [09.11] Recompute state after fallback — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B248.15** [09.12] Test 24/128 expert reduction semantics — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B249 — 15 acceptance checks

- [ ] **B249.01** [10.10] Compare all entropy blocks to CPU — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.02** [10.11] Investigate historical 563/566 failures — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.03** [10.12] Prohibit silent CPU fallback in certified path — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.04** [11.10] Rebalance after device loss — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.05** [11.11] Verify single-GPU fallback quality — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.06** [11.12] Run concurrent agent decode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.07** [12.10] Verify entropy decode reference — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.08** [12.11] Verify tokenizer encode/decode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.09** [12.12] Measure thread scaling — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.10** [13.10] Verify truncated-context policy — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.11** [13.11] Verify dual-GPU KV owner — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.12** [13.12] Test 100K-token metadata bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.13** [14.10] Prevent duplicate streamed bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.14** [14.11] Verify server/client stream agreement — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B249.15** [14.12] Compare reference token IDs — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B250 — 15 acceptance checks

- [ ] **B250.01** [15.10] Reject unsupported metadata explicitly — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.02** [15.11] Load known reference prompts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.03** [15.12] Compare CPU logits — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.04** [16.10] Provide model load/unload feedback — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.05** [16.11] Enforce authentication on exposed ports — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.06** [16.12] Validate tool-call responses — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.07** [17.10] Enforce timeout — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.08** [17.11] Prevent duplicate emitted tokens — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.09** [17.12] Expose provider health to UI — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.10** [18.10] Prevent stale result reuse — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.11** [18.11] Support workspace file operations — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.12** [18.12] Support browser and debugger tools — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.13** [19.10] Inspect variables and threads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.14** [19.11] Capture debugger stdout/stderr — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B250.15** [19.12] Propagate target exit status — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B251 — 15 acceptance checks

- [ ] **B251.01** [20.10] Terminate orphan child — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.02** [20.11] Resize terminal viewport — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.03** [20.12] Select shell profile — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.04** [21.10] Dispose navigation callbacks — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.05** [21.11] Isolate browser sessions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.06** [21.12] Invoke browser agent tool — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.07** [22.10] Plan bounded actions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.08** [22.11] Validate mouse coordinates — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.09** [22.12] Validate keyboard action policy — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.10** [23.10] Handle reconnect — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.11** [23.11] Handle display resolution change — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.12** [23.12] Handle encoder failure — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.13** [24.10] Connect REAPSELF records — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.14** [24.11] Connect Deep2 runtime — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B251.15** [24.12] Support format migration — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B252 — 15 acceptance checks

- [ ] **B252.01** [25.10] Connect DAP debugger — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.02** [25.11] Connect IDE view — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.03** [25.12] Integrate ROM model loader — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.04** [26.10] Request residency admission — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.05** [26.11] Report progress — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.06** [26.12] Support cancellation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.07** [27.10] Invalidate GPU residency — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.08** [27.11] Coordinate active requests — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.09** [27.12] Reject stale model identity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.10** [28.10] Recover after TTS failure — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.11** [28.11] Release audio buffers — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.12** [28.12] Expose IDE UI control — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.13** [29.10] Verify nonce uniqueness — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.14** [29.11] Verify key lifecycle — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B252.15** [29.12] Reject tampered encrypted package — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B253 — 15 acceptance checks

- [ ] **B253.01** [30.10] Exclude archived reference objects — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.02** [30.11] Inventory runtime dependencies — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.03** [30.12] Build portable artifact — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.04** [31.10] Run R9700-only endurance — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.05** [31.11] Run RX7800XT-only endurance — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.06** [31.12] Run dual-GPU endurance — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.07** [01.13] Verify package identity and L2 checksums — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.08** [01.14] Connect device-resident reconstruction to consumers — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.09** [01.15] Produce reproducible standalone REAPSELF certificate — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.10** [02.13] Sustain dual-GPU decoding without fallback — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.11** [02.14] Measure decode TPS and memory at fixed SHA — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.12** [02.15] Issue R19/R20 native runtime acceptance receipts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.13** [03.13] Prove no memoryless host-to-GPU spill — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.14** [03.14] Stress concurrent session acquire/release — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B253.15** [03.15] Certify live R9700/RX7800XT memory bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B254 — 15 acceptance checks

- [ ] **B254.01** [04.13] Verify CPU/GPU architecture parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.02** [04.14] Test source-independent runtime reload — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.03** [04.15] Produce original architecture runtime certificate — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.04** [05.13] Connect ScreenPilot vision inference — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.05** [05.14] Run repeated IDE cold-start and shutdown — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.06** [05.15] Certify editor+AI+agent E2E workflow — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.07** [06.13] Perform clean-machine installer smoke — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.08** [06.14] Freeze signed release manifest and hashes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.09** [06.15] Publish only after all mandatory gates PASS — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.10** [07.13] Test async fence completion — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.11** [07.14] Benchmark warm/cold GPU decode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.12** [07.15] Publish Q4/Q6 GPU parity receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.13** [08.13] Test cancellation mid-scan — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.14** [08.14] Measure SSM throughput — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B254.15** [08.15] Publish SSM GPU certificate — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B255 — 15 acceptance checks

- [ ] **B255.01** [09.13] Compare original/reduced coherent generation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.02** [09.14] Run 1K-token MoE endurance — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.03** [09.15] Publish device-loss-free MoE receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.04** [10.13] Reduce decoded host staging — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.05** [10.14] Verify GPU lease handoff — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.06** [10.15] Publish full-parity entropy receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.07** [11.13] Measure dual-GPU throughput — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.08** [11.14] Measure transfer overhead — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.09** [11.15] Issue dual-GPU acceptance receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.10** [12.13] Detect nonfinite logits — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.11** [12.14] Check CPU fallback ownership — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.12** [12.15] Publish scalar reference hash — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.13** [13.13] Compare GPU/CPU cache parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.14** [13.14] Stress 1000 session reuses — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B255.15** [13.15] Publish KV lifecycle receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B256 — 15 acceptance checks

- [ ] **B256.01** [14.13] Test troublesome model templates — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.02** [14.14] Run long Unicode generation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.03** [14.15] Publish tokenizer acceptance — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.04** [15.13] Compare Vulkan logits — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.05** [15.14] Record per-family limitations — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.06** [15.15] Publish architecture support matrix — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.07** [16.13] Handle request timeouts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.08** [16.14] Run sustained 100-client test — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.09** [16.15] Publish server compatibility receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.10** [17.13] Integrate agent execution — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.11** [17.14] Record provider fallback reason — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.12** [17.15] Publish Colibri E2E receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.13** [18.13] Test repeated tool-failure recovery — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.14** [18.14] Benchmark cold and warm runs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B256.15** [18.15] Publish agent reliability receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B257 — 15 acceptance checks

- [ ] **B257.01** [19.13] Restart debug session — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.02** [19.14] Clean stale debug resources — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.03** [19.15] Publish DAP integration receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.04** [20.13] Reopen terminal session — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.05** [20.14] Stress repeated command execution — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.06** [20.15] Publish terminal acceptance — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.07** [21.13] Observe WebView dependency packaging — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.08** [21.14] Test repeated open/close — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.09** [21.15] Publish browser acceptance — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.10** [22.13] Cancel in-progress action — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.11** [22.14] Stress see-reason-act loop — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.12** [22.15] Publish visual inference E2E receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.13** [23.13] Test Windows runtime lifecycle — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.14** [23.14] Package required components — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B257.15** [23.15] Publish Sunshine acceptance — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B258 — 15 acceptance checks

- [ ] **B258.01** [24.13] Prove exact reconstruction where promised — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.02** [24.14] Test memory-bounded ROM decode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.03** [24.15] Publish ROM certification — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.04** [25.13] Handle unsupported target explicitly — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.05** [25.14] Test real representative workload — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.06** [25.15] Publish emulator certificate — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.07** [26.13] Handle clean unload — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.08** [26.14] Recover from bad package — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.09** [26.15] Publish loader support matrix — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.10** [27.13] Exercise concurrent patch attempts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.11** [27.14] Remove archived no-op patch symbols — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.12** [27.15] Publish patch correctness receipt — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.13** [28.13] Expose agent tool safely — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.14** [28.14] Test 100 repeated syntheses — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B258.15** [28.15] Publish TTS acceptance — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B259 — 15 acceptance checks

- [ ] **B259.01** [29.13] Detect embedded secrets — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.02** [29.14] Validate dependency provenance — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.03** [29.15] Publish config and security receipts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.04** [30.13] Generate artifact SHA-256 manifest — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.05** [30.14] Perform clean checkout smoke — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.06** [30.15] Block promotion on missing evidence — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.07** [31.13] Run cancellation/device-loss storm — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.08** [31.14] Verify source-bound all-green receipts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.09** [31.15] Freeze signed production certificate — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.10** [01.01] Prove package-only reconstruction with original GGUF absent — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.11** [01.02] Confirm RAW and ZERO codec byte parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.12** [01.03] Confirm CONSTANT and REPEAT codec byte parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.13** [02.01] Capture CPU reference prefill logits — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.14** [02.02] Capture native prefill logits — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B259.15** [02.03] Report first-divergent token/op — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B260 — 15 acceptance checks

- [ ] **B260.01** [03.01] Enforce generation-qualified admission/release — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.02** [03.02] Reject stale/double lease release — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.03** [03.03] Coalesce same-tensor concurrent acquisitions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.04** [04.01] Use actual immutable file-backed tensor bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.05** [04.02] Enforce transactional patch publication — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.06** [04.03] Reconstruct base before patch reapply — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.07** [05.01] Preserve dirty-state across failed save — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.08** [05.02] Restore active tab selection on load failure — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.09** [05.03] Validate all tab identity boundaries — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.10** [06.01] Parse-check release verification scripts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.11** [06.02] Reject certification without source SHA — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.12** [06.03] Verify receipt-to-source identity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.13** [07.01] Enumerate R9700 and RX7800XT physical adapters — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.14** [07.02] Verify PCI and vendor identity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B260.15** [07.03] Validate Q4_K packed block geometry — evidence: `commit:` / `test:` / `result:` / `receipt:`

**No production certification inferred from this inventory.** The final release still requires native Deep2 and REAPSELF parity, Beaconism physical RAM/VRAM stress, a real Win32 GUI launch and SHA-bound verified artifacts.
