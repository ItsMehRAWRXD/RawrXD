# Wave 27 — B261–B280 source-bound closure tasks

**Scope:** 10 primary + 10 kicker batches, 15 actions each, with 300 distinct canonical IDs from the 465-target master. This is not a claim of 300 newly implemented features or completed tests.

**Acceptance:** for each checkbox: record shipping commit SHA, exact production source change (or verified existing implementation), a positive and negative executable regression, a runtime/hardware receipt where relevant, and a test result. Do not mark complete without evidence.

**Release gate:** PROMOTE=0 until all mandatory source-bound acceptance tests and production hardware/Windows GUI workflows pass. Do not force push, and do not overwrite PR #151 or overlapping PRs #206/#207/#250/#251.

**Blockers:** Deep2 #151 remains nonmergeable; original launcher requires native Windows GUI open/clean exit evidence; REAPSELF entropy needs real CPU/GPU exact parity; Beaconism real AMD VRAM/concurrency tests; SSM/MoE numerical stability; full agent E2E; release SHA-bound proof.

**Six-ledger first three each:** 01 REAPSELF, 02 Deep2, 03 Beaconism, 04 Original architecture, 05 IDE, 06 production release; the six ledgers appear in B261 and B262.

## Primary B261
- [ ] **B261.01** [01.01] Prove package-only reconstruction with original GGUF absent | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.02** [01.02] Confirm RAW and ZERO codec byte parity | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.03** [01.03] Confirm CONSTANT and REPEAT codec byte parity | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.04** [02.01] Capture CPU reference prefill logits | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.05** [02.02] Capture native prefill logits | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.06** [02.03] Report first-divergent token/op | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.07** [03.01] Enforce generation-qualified admission/release | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.08** [03.02] Reject stale/double lease release | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.09** [03.03] Coalesce same-tensor concurrent acquisitions | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.10** [04.01] Use actual immutable file-backed tensor bytes | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.11** [04.02] Enforce transactional patch publication | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.12** [04.03] Reconstruct base before patch reapply | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.13** [05.01] Preserve dirty-state across failed save | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.14** [05.02] Restore active tab selection on load failure | proof: commit, executable test, exact-SHA receipt
- [ ] **B261.15** [05.03] Validate all tab identity boundaries | proof: commit, executable test, exact-SHA receipt

## Primary B262
- [ ] **B262.01** [06.01] Parse-check release verification scripts | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.02** [06.02] Reject certification without source SHA | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.03** [06.03] Verify receipt-to-source identity | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.04** [07.01] Enumerate R9700 and RX7800XT physical adapters | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.05** [07.02] Verify PCI and vendor identity | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.06** [07.03] Validate Q4_K packed block geometry | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.07** [08.01] Discover SSM architecture in model metadata | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.08** [08.02] Map input projection tensor shapes | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.09** [08.03] Implement depthwise causal conv1d | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.10** [09.01] Validate expert count and active-expert metadata | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.11** [09.02] Compare router top-k indices | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.12** [09.03] Verify expert weight quantization | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.13** [10.01] Freeze CPU range-coder golden vectors | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.14** [10.02] Validate Fenwick update arithmetic | proof: commit, executable test, exact-SHA receipt
- [ ] **B262.15** [10.03] Match Fenwick rescale threshold | proof: commit, executable test, exact-SHA receipt

## Primary B263
- [ ] **B263.01** [11.01] Record exact physical GPU identities | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.02** [11.02] Assign layers by available VRAM | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.03** [11.03] Enforce per-device residency limits | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.04** [12.01] Choose deterministic scalar baseline | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.05** [12.02] Validate Q4_K unpacking | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.06** [12.03] Validate Q6_K unpacking | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.07** [13.01] Reset KV metadata on new request | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.08** [13.02] Reject overflow at max position | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.09** [13.03] Isolate concurrent session KV | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.10** [14.01] Parse tokenizer metadata safely | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.11** [14.02] Validate vocabulary size | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.12** [14.03] Preserve architecture special tokens | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.13** [15.01] Identify supported dense GPT model | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.14** [15.02] Identify Llama/Qwen attention | proof: commit, executable test, exact-SHA receipt
- [ ] **B263.15** [15.03] Identify Nemotron hybrid blocks | proof: commit, executable test, exact-SHA receipt

## Primary B264
- [ ] **B264.01** [16.01] Bind loopback server lifecycle | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.02** [16.02] Implement model listing | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.03** [16.03] Validate completion request JSON | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.04** [17.01] Discover local provider endpoint | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.05** [17.02] Validate model listing schema | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.06** [17.03] Select provider model | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.07** [18.01] Validate tool schema | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.08** [18.02] Check tool permission policy | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.09** [18.03] Bind authorized model endpoint | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.10** [19.01] Launch debug adapter process | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.11** [19.02] Attach when advertised | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.12** [19.03] Set and clear breakpoints | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.13** [20.01] Create native child process | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.14** [20.02] Apply requested cwd | proof: commit, executable test, exact-SHA receipt
- [ ] **B264.15** [20.03] Inject environment block | proof: commit, executable test, exact-SHA receipt

## Primary B265
- [ ] **B265.01** [21.01] Load HTTPS site | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.02** [21.02] Handle certificate errors | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.03** [21.03] Navigate forward/back | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.04** [22.01] Capture fresh screen frame | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.05** [22.02] Authenticate capture session | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.06** [22.03] Enforce user action permissions | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.07** [23.01] Locate canonical Sunshine implementation | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.08** [23.02] Identify build target | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.09** [23.03] Link native IDE command | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.10** [24.01] Version ROM format | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.11** [24.02] Bind source model SHA | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.12** [24.03] Enumerate stored tensors | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.13** [25.01] Define supported emulated targets | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.14** [25.02] Load canonical emulator implementation | proof: commit, executable test, exact-SHA receipt
- [ ] **B265.15** [25.03] Implement memory address model | proof: commit, executable test, exact-SHA receipt

## Primary B266
- [ ] **B266.01** [26.01] Select GGUF path | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.02** [26.02] Enumerate GGUF shards | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.03** [26.03] Select REAP package | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.04** [27.01] Resolve original tensor by model SHA | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.05** [27.02] Validate patch type | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.06** [27.03] Validate patch range | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.07** [28.01] Initialize native TTS backend | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.08** [28.02] Enumerate installed voices | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.09** [28.03] Select requested voice | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.10** [29.01] Define config schema/version | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.11** [29.02] Load persisted settings | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.12** [29.03] Apply environment overrides | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.13** [30.01] Record branch head SHA | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.14** [30.02] Deduplicate redundant CI triggers | proof: commit, executable test, exact-SHA receipt
- [ ] **B266.15** [30.03] Compile clean Win32 Release | proof: commit, executable test, exact-SHA receipt

## Primary B267
- [ ] **B267.01** [31.01] Record model loading cold time | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.02** [31.02] Record REAPSELF package loading time | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.03** [31.03] Measure cold prefill TPS | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.04** [01.04] Confirm DICTIONARY reference bounds | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.05** [01.05] Confirm BITPACK and DELTA parity | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.06** [01.06] Confirm RLE and LZ parity | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.07** [02.04] Verify Q4_K lm_head GEMV parity | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.08** [02.05] Verify Q6_K dequant/GEMV parity | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.09** [02.06] Verify MXFP4 router/expert parity | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.10** [03.04] Preserve pinned residency through eviction | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.11** [03.05] Bound prefetch queue and cancellation | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.12** [03.06] Drain shutdown futures before destruction | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.13** [04.04] Check patch toggle and removal rollback | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.14** [04.05] Bound base-plus-patch-plus-staging memory | proof: commit, executable test, exact-SHA receipt
- [ ] **B267.15** [04.06] Resolve real native backend entrypoints | proof: commit, executable test, exact-SHA receipt

## Primary B268
- [ ] **B268.01** [05.04] Recover UTF-8 and unsaved document sessions | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.02** [05.05] Test canonical GUI launcher from clean checkout | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.03** [05.06] Run Win32 terminal lifecycle smoke | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.04** [06.04] Check artifact length, checksum and mutation | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.05** [06.05] Preserve failed-job logs | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.06** [06.06] Generate CTest JUnit artifacts | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.07** [07.04] Verify Q4_K block-wise dot products | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.08** [07.05] Validate Q6_K scales and zero points | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.09** [07.06] Compare Vulkan GEMV output to scalar CPU | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.10** [08.04] Verify convolution padding boundaries | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.11** [08.05] Verify recurrent scan state | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.12** [08.06] Handle state reset on new request | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.13** [09.04] Implement safe expert GEMV dispatch | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.14** [09.05] Verify routing permutation | proof: commit, executable test, exact-SHA receipt
- [ ] **B268.15** [09.06] Implement bounded dispatch batching | proof: commit, executable test, exact-SHA receipt

## Primary B269
- [ ] **B269.01** [10.04] Verify initial range-code bytes | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.02** [10.05] Verify cumulative model lookup | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.03** [10.06] Verify bitstream termination | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.04** [11.04] Avoid duplicate tensor uploads | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.05** [11.05] Bind KV buffers to owning device | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.06** [11.06] Synchronize cross-device transfers | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.07** [12.04] Validate MXFP4 decoding | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.08** [12.05] Verify norm operations | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.09** [12.06] Verify attention score and softmax | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.10** [13.04] Validate prefill-to-decode handoff | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.11** [13.05] Test per-token KV append | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.12** [13.06] Test attention over cached keys | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.13** [14.04] Handle Harmony and plain templates | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.14** [14.05] Verify token-to-byte decode | proof: commit, executable test, exact-SHA receipt
- [ ] **B269.15** [14.06] Handle split UTF-8 sequences | proof: commit, executable test, exact-SHA receipt

## Primary B270
- [ ] **B270.01** [15.04] Identify GPT-OSS MoE | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.02** [15.05] Identify SSM/Mamba topology | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.03** [15.06] Validate tensor-name mapping | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.04** [16.04] Validate chat template selection | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.05** [16.05] Stream valid SSE events | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.06** [16.06] Handle cancellation/disconnect | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.07** [17.04] Forward generation request | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.08** [17.05] Receive streaming SSE | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.09** [17.06] Handle empty chunks | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.10** [18.04] Track per-agent conversation | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.11** [18.05] Constrain tool recursion | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.12** [18.06] Capture stdout/stderr separately | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.13** [19.04] Verify conditional breakpoint handling | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.14** [19.05] Step over | proof: commit, executable test, exact-SHA receipt
- [ ] **B270.15** [19.06] Step into | proof: commit, executable test, exact-SHA receipt

## Kicker B271
- [ ] **B271.01** [20.04] Write stdin reliably | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.02** [20.05] Capture stdout | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.03** [20.06] Capture stderr | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.04** [21.04] Expose DOM title | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.05** [21.05] Expose DOM body | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.06** [21.06] Implement limited JS bridge | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.07** [22.04] Reject stale screenshot | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.08** [22.05] Preserve monitor geometry | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.09** [22.06] Calibrate DPI scaling | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.10** [23.04] Expose configuration surface | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.11** [23.05] Start and stop engine safely | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.12** [23.06] Validate capture/display pipeline | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.13** [24.04] Preserve reconstruction metadata | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.14** [24.05] Validate physical offsets | proof: commit, executable test, exact-SHA receipt
- [ ] **B271.15** [24.06] Verify ROM manifest checksum | proof: commit, executable test, exact-SHA receipt

## Kicker B272
- [ ] **B272.01** [25.04] Implement CPU/device register abstraction | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.02** [25.05] Decode valid instructions | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.03** [25.06] Trap invalid instructions | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.04** [26.04] Select REAPSELF package | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.05** [26.05] Select ROM image | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.06** [26.06] Validate container metadata | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.07** [27.04] Bound patch allocation | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.08** [27.05] Apply patch transactionally | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.09** [27.06] Rollback after read failure | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.10** [28.04] Normalize UTF-8 input | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.11** [28.05] Handle punctuation and pauses | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.12** [28.06] Stream synthesized samples | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.13** [29.04] Apply CLI precedence | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.14** [29.05] Reject invalid GPU selection | proof: commit, executable test, exact-SHA receipt
- [ ] **B272.15** [29.06] Validate model paths | proof: commit, executable test, exact-SHA receipt

## Kicker B273
- [ ] **B273.01** [30.04] Compile independent C++17 tests | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.02** [30.05] Register complete CTest suite | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.03** [30.06] Retain JUnit and failure logs | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.04** [31.04] Measure warm prefill TPS | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.05** [31.05] Measure sustained decode TPS | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.06** [31.06] Record RAM/VRAM peak | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.07** [01.07] Prove range-entropy decoder exactness | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.08** [01.08] Verify GPU Fenwick decoder against CPU on every record | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.09** [01.09] Reject corrupt record before output publication | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.10** [02.07] Complete SSM causal convolution | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.11** [02.08] Complete SSM recurrent update | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.12** [02.09] Complete gated attention parity | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.13** [03.07] Verify reentrant observer callbacks | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.14** [03.08] Account RAM alignment and mapped bytes | proof: commit, executable test, exact-SHA receipt
- [ ] **B273.15** [03.09] Account external GPU reservations | proof: commit, executable test, exact-SHA receipt

## Kicker B274
- [ ] **B274.01** [04.07] Exclude archived linker stubs | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.02** [04.08] Validate model architecture metadata | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.03** [04.09] Connect canonical REAP ROM loader | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.04** [05.07] Run DAP launch/step/stop smoke | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.05** [05.08] Verify browser HTTPS and DOM | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.06** [05.09] Verify workspace indexing and file search | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.07** [06.07] Build Win32 native Release cleanly | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.08** [06.08] Build Linux reference closure targets | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.09** [06.09] Detect unresolved symbols and no-op stubs | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.10** [07.07] Bound shader dispatch dimensions | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.11** [07.08] Reject zero-size dispatch | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.12** [07.09] Test 5632-to-32000 lm_head geometry | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.13** [08.07] Reject state dimension overflow | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.14** [08.08] Support chunked prefill | proof: commit, executable test, exact-SHA receipt
- [ ] **B274.15** [08.09] Support token-by-token decode | proof: commit, executable test, exact-SHA receipt

## Kicker B275
- [ ] **B275.01** [09.07] Synchronize expert output reduction | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.02** [09.08] Recover from injected device loss | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.03** [09.09] Quarantine only failing GPU | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.04** [10.07] Validate GPU block offsets | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.05** [10.08] Reject truncated block transfer | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.06** [10.09] Handle GPU decoder cancellation | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.07** [11.07] Track command-buffer ownership | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.08** [11.08] Test draft/target split | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.09** [11.09] Test device-specific quarantine | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.10** [12.07] Verify RoPE positions | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.11** [12.08] Verify MoE router and expert GEMV | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.12** [12.09] Verify SSM state updates | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.13** [13.07] Test cache layout across GQA heads | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.14** [13.08] Handle cancellation cleanup | proof: commit, executable test, exact-SHA receipt
- [ ] **B275.15** [13.09] Handle unload/reload cleanup | proof: commit, executable test, exact-SHA receipt

## Kicker B276
- [ ] **B276.01** [14.07] Reject invalid continuation bytes | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.02** [14.08] Handle cancellation mid-codepoint | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.03** [14.09] Apply EOS and stop sequences | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.04** [15.07] Validate head count and GQA factors | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.05** [15.08] Validate layer index bounds | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.06** [15.09] Validate FFN dimensions | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.07** [16.07] Enforce concurrent request admission | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.08** [16.08] Reject oversized payloads | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.09** [16.09] Bound worker threads | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.10** [17.07] Handle malformed JSON chunks | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.11** [17.08] Cancel in-flight request | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.12** [17.09] Reconnect after transport loss | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.13** [18.07] Return exact process exit code | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.14** [18.08] Apply tool-call timeout | proof: commit, executable test, exact-SHA receipt
- [ ] **B276.15** [18.09] Cancel spawned commands | proof: commit, executable test, exact-SHA receipt

## Kicker B277
- [ ] **B277.01** [19.07] Step out | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.02** [19.08] Pause and continue | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.03** [19.09] Inspect stack frames | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.04** [20.07] Report exact exit code | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.05** [20.08] Support Unicode output | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.06** [20.09] Cancel active command | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.07** [21.07] Prevent cross-origin leakage | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.08** [21.08] Cancel navigation | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.09** [21.09] Handle offline mode | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.10** [22.07] Support multi-monitor coordinates | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.11** [22.08] Connect actual vision model | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.12** [22.09] Generate structured observation | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.13** [23.07] Validate input routing | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.14** [23.08] Constrain network exposure | proof: commit, executable test, exact-SHA receipt
- [ ] **B277.15** [23.09] Authenticate sessions | proof: commit, executable test, exact-SHA receipt

## Kicker B278
- [ ] **B278.01** [24.07] Reject corrupt ROM input | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.02** [24.08] Support stream-only ROM loader | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.03** [24.09] Map ROM architecture | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.04** [25.07] Validate resource bounds | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.05** [25.08] Test deterministic execution | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.06** [25.09] Expose step/run/pause API | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.07** [26.07] Validate tokenizer compatibility | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.08** [26.08] Determine architecture | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.09** [26.09] Choose CPU/Vulkan backend | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.10** [27.07] Reconstruct immutable base | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.11** [27.08] Avoid patch ordering drift | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.12** [27.09] Invalidate CPU cache | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.13** [28.07] Cancel synthesis | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.14** [28.08] Reject empty text | proof: commit, executable test, exact-SHA receipt
- [ ] **B278.15** [28.09] Handle lost output device | proof: commit, executable test, exact-SHA receipt

## Kicker B279
- [ ] **B279.01** [29.07] Validate server endpoints | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.02** [29.08] Migrate old configuration | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.03** [29.09] Inventory Carmilla cipher algorithm | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.04** [30.07] Enumerate linked native symbols | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.05** [30.08] Identify reachable no-op stubs | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.06** [30.09] Replace production placeholders | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.07** [31.07] Record GPU submissions per token | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.08** [31.08] Measure cache hit ratio | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.09** [31.09] Measure reconstruction throughput | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.10** [01.10] Bound transient scratch workspace | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.11** [01.11] Enforce host-only Beaconism admission in memoryless mode | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.12** [01.12] Release generation-qualified reservations on every exit | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.13** [02.10] Enable safe native Vulkan MoE routing | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.14** [02.11] Prove persistent KV read/write ownership | proof: commit, executable test, exact-SHA receipt
- [ ] **B279.15** [02.12] Verify multistep prefill-to-decode parity | proof: commit, executable test, exact-SHA receipt

## Kicker B280
- [ ] **B280.01** [03.10] Reject device-unsafe placement after quarantine | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.02** [03.11] Recover only drained device generations | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.03** [03.12] Track cross-GPU ownership and transfers | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.04** [04.10] Connect native emulator execution | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.05** [04.11] Verify MASM symbol ownership | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.06** [04.12] Connect GPU tensor consumption | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.07** [05.10] Verify model selector and backend discovery | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.08** [05.11] Verify agent tool permissions and cancellation | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.09** [05.12] Connect Sunshine lifecycle to IDE | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.10** [06.10] Build independently reproducible package | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.11** [06.11] Inventory shipping binary dependencies | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.12** [06.12] Capture dual-GPU hardware receipts | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.13** [07.10] Isolate first divergent reduction op | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.14** [07.11] Validate accumulator precision | proof: commit, executable test, exact-SHA receipt
- [ ] **B280.15** [07.12] Test descriptor lifetime across dispatch | proof: commit, executable test, exact-SHA receipt

**Inventory:** 300 unique canonical master links; all 465 master acceptance targets remain in force, including 165 not scheduled in this particular wave. Previous checklist rotations may overlap and do not increase the unique requirements.