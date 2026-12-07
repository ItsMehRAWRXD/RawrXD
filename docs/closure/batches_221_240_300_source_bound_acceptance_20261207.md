# RawrXD Wave 25: B221–B240, 10 primary + 10 kicker × 15

**SCHEDULED / UNVERIFIED — NOT 300 IMPLEMENTATIONS.** This wave selects 300 distinct requirements from the existing 465 canonical master targets. Since the master has only 465 requirements and earlier waves intentionally rotate them, these are rechecks, not 300 new global items. Do not check boxes without immutable source SHA, test command, observed result, and hardware/GUI receipt where needed. `PROMOTE=0`.

**Required distribution:** 5 subsystem families × 3 tasks per batch. Six core ledgers get their first three on B221/B222: REAPSELF, Deep2, Beaconism, Original Architecture, Expanded IDE, Production Release. All 31 subsystem ledgers appear. Remaining tasks rotate deterministically through the first 12 acceptance criteria per family.

**Concurrent safety:** Base is `2827d86298c7b6a283bb3f3e9da2e726eb472249`. No force push or writes to Deep2/launcher conflict branches. Compare with PRs #151/#218/#230/#231/#237/#238/#240 before integration. Winning a PR merge is not a Windows GUI or physical AMD GPU receipt.

## Primary B221 — 15 distinct acceptance checks

- [ ] **B221.01** [01.01] Prove package-only reconstruction with original GGUF absent — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.02** [01.02] Confirm RAW and ZERO codec byte parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.03** [01.03] Confirm CONSTANT and REPEAT codec byte parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.04** [02.01] Capture CPU reference prefill logits — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.05** [02.02] Capture native prefill logits — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.06** [02.03] Report first-divergent token/op — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.07** [03.01] Enforce generation-qualified admission/release — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.08** [03.02] Reject stale/double lease release — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.09** [03.03] Coalesce same-tensor concurrent acquisitions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.10** [04.01] Use actual immutable file-backed tensor bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.11** [04.02] Enforce transactional patch publication — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.12** [04.03] Reconstruct base before patch reapply — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.13** [05.01] Preserve dirty-state across failed save — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.14** [05.02] Restore active tab selection on load failure — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B221.15** [05.03] Validate all tab identity boundaries — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B222 — 15 distinct acceptance checks

- [ ] **B222.01** [06.01] Parse-check release verification scripts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.02** [06.02] Reject certification without source SHA — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.03** [06.03] Verify receipt-to-source identity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.04** [07.01] Enumerate R9700 and RX7800XT physical adapters — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.05** [07.02] Verify PCI and vendor identity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.06** [07.03] Validate Q4_K packed block geometry — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.07** [08.01] Discover SSM architecture in model metadata — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.08** [08.02] Map input projection tensor shapes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.09** [08.03] Implement depthwise causal conv1d — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.10** [09.01] Validate expert count and active-expert metadata — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.11** [09.02] Compare router top-k indices — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.12** [09.03] Verify expert weight quantization — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.13** [10.01] Freeze CPU range-coder golden vectors — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.14** [10.02] Validate Fenwick update arithmetic — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B222.15** [10.03] Match Fenwick rescale threshold — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B223 — 15 distinct acceptance checks

- [ ] **B223.01** [11.01] Record exact physical GPU identities — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.02** [11.02] Assign layers by available VRAM — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.03** [11.03] Enforce per-device residency limits — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.04** [12.01] Choose deterministic scalar baseline — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.05** [12.02] Validate Q4_K unpacking — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.06** [12.03] Validate Q6_K unpacking — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.07** [13.01] Reset KV metadata on new request — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.08** [13.02] Reject overflow at max position — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.09** [13.03] Isolate concurrent session KV — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.10** [14.01] Parse tokenizer metadata safely — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.11** [14.02] Validate vocabulary size — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.12** [14.03] Preserve architecture special tokens — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.13** [15.01] Identify supported dense GPT model — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.14** [15.02] Identify Llama/Qwen attention — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B223.15** [15.03] Identify Nemotron hybrid blocks — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B224 — 15 distinct acceptance checks

- [ ] **B224.01** [16.01] Bind loopback server lifecycle — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.02** [16.02] Implement model listing — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.03** [16.03] Validate completion request JSON — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.04** [17.01] Discover local provider endpoint — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.05** [17.02] Validate model listing schema — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.06** [17.03] Select provider model — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.07** [18.01] Validate tool schema — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.08** [18.02] Check tool permission policy — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.09** [18.03] Bind authorized model endpoint — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.10** [19.01] Launch debug adapter process — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.11** [19.02] Attach when advertised — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.12** [19.03] Set and clear breakpoints — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.13** [20.01] Create native child process — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.14** [20.02] Apply requested cwd — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B224.15** [20.03] Inject environment block — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B225 — 15 distinct acceptance checks

- [ ] **B225.01** [21.01] Load HTTPS site — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.02** [21.02] Handle certificate errors — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.03** [21.03] Navigate forward/back — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.04** [22.01] Capture fresh screen frame — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.05** [22.02] Authenticate capture session — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.06** [22.03] Enforce user action permissions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.07** [23.01] Locate canonical Sunshine implementation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.08** [23.02] Identify build target — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.09** [23.03] Link native IDE command — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.10** [24.01] Version ROM format — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.11** [24.02] Bind source model SHA — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.12** [24.03] Enumerate stored tensors — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.13** [25.01] Define supported emulated targets — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.14** [25.02] Load canonical emulator implementation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B225.15** [25.03] Implement memory address model — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B226 — 15 distinct acceptance checks

- [ ] **B226.01** [26.01] Select GGUF path — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.02** [26.02] Enumerate GGUF shards — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.03** [26.03] Select REAP package — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.04** [27.01] Resolve original tensor by model SHA — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.05** [27.02] Validate patch type — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.06** [27.03] Validate patch range — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.07** [28.01] Initialize native TTS backend — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.08** [28.02] Enumerate installed voices — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.09** [28.03] Select requested voice — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.10** [29.01] Define config schema/version — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.11** [29.02] Load persisted settings — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.12** [29.03] Apply environment overrides — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.13** [30.01] Record branch head SHA — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.14** [30.02] Deduplicate redundant CI triggers — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B226.15** [30.03] Compile clean Win32 Release — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B227 — 15 distinct acceptance checks

- [ ] **B227.01** [31.01] Record model loading cold time — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.02** [31.02] Record REAPSELF package loading time — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.03** [31.03] Measure cold prefill TPS — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.04** [01.04] Confirm DICTIONARY reference bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.05** [01.05] Confirm BITPACK and DELTA parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.06** [01.06] Confirm RLE and LZ parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.07** [02.04] Verify Q4_K lm_head GEMV parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.08** [02.05] Verify Q6_K dequant/GEMV parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.09** [02.06] Verify MXFP4 router/expert parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.10** [03.04] Preserve pinned residency through eviction — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.11** [03.05] Bound prefetch queue and cancellation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.12** [03.06] Drain shutdown futures before destruction — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.13** [04.04] Check patch toggle and removal rollback — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.14** [04.05] Bound base-plus-patch-plus-staging memory — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B227.15** [04.06] Resolve real native backend entrypoints — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B228 — 15 distinct acceptance checks

- [ ] **B228.01** [05.04] Recover UTF-8 and unsaved document sessions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.02** [05.05] Test canonical GUI launcher from clean checkout — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.03** [05.06] Run Win32 terminal lifecycle smoke — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.04** [06.04] Check artifact length, checksum and mutation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.05** [06.05] Preserve failed-job logs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.06** [06.06] Generate CTest JUnit artifacts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.07** [07.04] Verify Q4_K block-wise dot products — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.08** [07.05] Validate Q6_K scales and zero points — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.09** [07.06] Compare Vulkan GEMV output to scalar CPU — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.10** [08.04] Verify convolution padding boundaries — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.11** [08.05] Verify recurrent scan state — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.12** [08.06] Handle state reset on new request — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.13** [09.04] Implement safe expert GEMV dispatch — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.14** [09.05] Verify routing permutation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B228.15** [09.06] Implement bounded dispatch batching — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B229 — 15 distinct acceptance checks

- [ ] **B229.01** [10.04] Verify initial range-code bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.02** [10.05] Verify cumulative model lookup — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.03** [10.06] Verify bitstream termination — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.04** [11.04] Avoid duplicate tensor uploads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.05** [11.05] Bind KV buffers to owning device — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.06** [11.06] Synchronize cross-device transfers — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.07** [12.04] Validate MXFP4 decoding — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.08** [12.05] Verify norm operations — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.09** [12.06] Verify attention score and softmax — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.10** [13.04] Validate prefill-to-decode handoff — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.11** [13.05] Test per-token KV append — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.12** [13.06] Test attention over cached keys — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.13** [14.04] Handle Harmony and plain templates — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.14** [14.05] Verify token-to-byte decode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B229.15** [14.06] Handle split UTF-8 sequences — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Primary B230 — 15 distinct acceptance checks

- [ ] **B230.01** [15.04] Identify GPT-OSS MoE — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.02** [15.05] Identify SSM/Mamba topology — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.03** [15.06] Validate tensor-name mapping — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.04** [16.04] Validate chat template selection — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.05** [16.05] Stream valid SSE events — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.06** [16.06] Handle cancellation/disconnect — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.07** [17.04] Forward generation request — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.08** [17.05] Receive streaming SSE — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.09** [17.06] Handle empty chunks — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.10** [18.04] Track per-agent conversation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.11** [18.05] Constrain tool recursion — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.12** [18.06] Capture stdout/stderr separately — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.13** [19.04] Verify conditional breakpoint handling — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.14** [19.05] Step over — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B230.15** [19.06] Step into — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B231 — 15 distinct acceptance checks

- [ ] **B231.01** [20.04] Write stdin reliably — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.02** [20.05] Capture stdout — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.03** [20.06] Capture stderr — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.04** [21.04] Expose DOM title — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.05** [21.05] Expose DOM body — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.06** [21.06] Implement limited JS bridge — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.07** [22.04] Reject stale screenshot — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.08** [22.05] Preserve monitor geometry — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.09** [22.06] Calibrate DPI scaling — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.10** [23.04] Expose configuration surface — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.11** [23.05] Start and stop engine safely — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.12** [23.06] Validate capture/display pipeline — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.13** [24.04] Preserve reconstruction metadata — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.14** [24.05] Validate physical offsets — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B231.15** [24.06] Verify ROM manifest checksum — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B232 — 15 distinct acceptance checks

- [ ] **B232.01** [25.04] Implement CPU/device register abstraction — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.02** [25.05] Decode valid instructions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.03** [25.06] Trap invalid instructions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.04** [26.04] Select REAPSELF package — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.05** [26.05] Select ROM image — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.06** [26.06] Validate container metadata — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.07** [27.04] Bound patch allocation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.08** [27.05] Apply patch transactionally — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.09** [27.06] Rollback after read failure — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.10** [28.04] Normalize UTF-8 input — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.11** [28.05] Handle punctuation and pauses — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.12** [28.06] Stream synthesized samples — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.13** [29.04] Apply CLI precedence — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.14** [29.05] Reject invalid GPU selection — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B232.15** [29.06] Validate model paths — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B233 — 15 distinct acceptance checks

- [ ] **B233.01** [30.04] Compile independent C++17 tests — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.02** [30.05] Register complete CTest suite — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.03** [30.06] Retain JUnit and failure logs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.04** [31.04] Measure warm prefill TPS — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.05** [31.05] Measure sustained decode TPS — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.06** [31.06] Record RAM/VRAM peak — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.07** [01.07] Prove range-entropy decoder exactness — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.08** [01.08] Verify GPU Fenwick decoder against CPU on every record — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.09** [01.09] Reject corrupt record before output publication — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.10** [02.07] Complete SSM causal convolution — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.11** [02.08] Complete SSM recurrent update — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.12** [02.09] Complete gated attention parity — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.13** [03.07] Verify reentrant observer callbacks — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.14** [03.08] Account RAM alignment and mapped bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B233.15** [03.09] Account external GPU reservations — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B234 — 15 distinct acceptance checks

- [ ] **B234.01** [04.07] Exclude archived linker stubs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.02** [04.08] Validate model architecture metadata — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.03** [04.09] Connect canonical REAP ROM loader — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.04** [05.07] Run DAP launch/step/stop smoke — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.05** [05.08] Verify browser HTTPS and DOM — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.06** [05.09] Verify workspace indexing and file search — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.07** [06.07] Build Win32 native Release cleanly — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.08** [06.08] Build Linux reference closure targets — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.09** [06.09] Detect unresolved symbols and no-op stubs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.10** [07.07] Bound shader dispatch dimensions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.11** [07.08] Reject zero-size dispatch — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.12** [07.09] Test 5632-to-32000 lm_head geometry — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.13** [08.07] Reject state dimension overflow — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.14** [08.08] Support chunked prefill — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B234.15** [08.09] Support token-by-token decode — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B235 — 15 distinct acceptance checks

- [ ] **B235.01** [09.07] Synchronize expert output reduction — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.02** [09.08] Recover from injected device loss — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.03** [09.09] Quarantine only failing GPU — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.04** [10.07] Validate GPU block offsets — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.05** [10.08] Reject truncated block transfer — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.06** [10.09] Handle GPU decoder cancellation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.07** [11.07] Track command-buffer ownership — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.08** [11.08] Test draft/target split — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.09** [11.09] Test device-specific quarantine — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.10** [12.07] Verify RoPE positions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.11** [12.08] Verify MoE router and expert GEMV — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.12** [12.09] Verify SSM state updates — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.13** [13.07] Test cache layout across GQA heads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.14** [13.08] Handle cancellation cleanup — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B235.15** [13.09] Handle unload/reload cleanup — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B236 — 15 distinct acceptance checks

- [ ] **B236.01** [14.07] Reject invalid continuation bytes — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.02** [14.08] Handle cancellation mid-codepoint — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.03** [14.09] Apply EOS and stop sequences — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.04** [15.07] Validate head count and GQA factors — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.05** [15.08] Validate layer index bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.06** [15.09] Validate FFN dimensions — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.07** [16.07] Enforce concurrent request admission — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.08** [16.08] Reject oversized payloads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.09** [16.09] Bound worker threads — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.10** [17.07] Handle malformed JSON chunks — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.11** [17.08] Cancel in-flight request — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.12** [17.09] Reconnect after transport loss — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.13** [18.07] Return exact process exit code — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.14** [18.08] Apply tool-call timeout — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B236.15** [18.09] Cancel spawned commands — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B237 — 15 distinct acceptance checks

- [ ] **B237.01** [19.07] Step out — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.02** [19.08] Pause and continue — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.03** [19.09] Inspect stack frames — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.04** [20.07] Report exact exit code — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.05** [20.08] Support Unicode output — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.06** [20.09] Cancel active command — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.07** [21.07] Prevent cross-origin leakage — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.08** [21.08] Cancel navigation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.09** [21.09] Handle offline mode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.10** [22.07] Support multi-monitor coordinates — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.11** [22.08] Connect actual vision model — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.12** [22.09] Generate structured observation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.13** [23.07] Validate input routing — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.14** [23.08] Constrain network exposure — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B237.15** [23.09] Authenticate sessions — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B238 — 15 distinct acceptance checks

- [ ] **B238.01** [24.07] Reject corrupt ROM input — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.02** [24.08] Support stream-only ROM loader — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.03** [24.09] Map ROM architecture — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.04** [25.07] Validate resource bounds — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.05** [25.08] Test deterministic execution — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.06** [25.09] Expose step/run/pause API — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.07** [26.07] Validate tokenizer compatibility — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.08** [26.08] Determine architecture — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.09** [26.09] Choose CPU/Vulkan backend — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.10** [27.07] Reconstruct immutable base — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.11** [27.08] Avoid patch ordering drift — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.12** [27.09] Invalidate CPU cache — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.13** [28.07] Cancel synthesis — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.14** [28.08] Reject empty text — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B238.15** [28.09] Handle lost output device — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B239 — 15 distinct acceptance checks

- [ ] **B239.01** [29.07] Validate server endpoints — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.02** [29.08] Migrate old configuration — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.03** [29.09] Inventory Carmilla cipher algorithm — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.04** [30.07] Enumerate linked native symbols — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.05** [30.08] Identify reachable no-op stubs — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.06** [30.09] Replace production placeholders — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.07** [31.07] Record GPU submissions per token — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.08** [31.08] Measure cache hit ratio — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.09** [31.09] Measure reconstruction throughput — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.10** [01.10] Bound transient scratch workspace — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.11** [01.11] Enforce host-only Beaconism admission in memoryless mode — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.12** [01.12] Release generation-qualified reservations on every exit — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.13** [02.10] Enable safe native Vulkan MoE routing — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.14** [02.11] Prove persistent KV read/write ownership — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B239.15** [02.12] Verify multistep prefill-to-decode parity — evidence: `commit:` / `test:` / `result:` / `receipt:`

## Kicker B240 — 15 distinct acceptance checks

- [ ] **B240.01** [03.10] Reject device-unsafe placement after quarantine — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.02** [03.11] Recover only drained device generations — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.03** [03.12] Track cross-GPU ownership and transfers — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.04** [04.10] Connect native emulator execution — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.05** [04.11] Verify MASM symbol ownership — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.06** [04.12] Connect GPU tensor consumption — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.07** [05.10] Verify model selector and backend discovery — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.08** [05.11] Verify agent tool permissions and cancellation — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.09** [05.12] Connect Sunshine lifecycle to IDE — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.10** [06.10] Build independently reproducible package — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.11** [06.11] Inventory shipping binary dependencies — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.12** [06.12] Capture dual-GPU hardware receipts — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.13** [07.10] Isolate first divergent reduction op — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.14** [07.11] Validate accumulator precision — evidence: `commit:` / `test:` / `result:` / `receipt:`
- [ ] **B240.15** [07.12] Test descriptor lifetime across dispatch — evidence: `commit:` / `test:` / `result:` / `receipt:`

**Certification:** All 300 entries remain unchecked by construction. No inference, GUI or physical-device parity PASS is inferred from scheduling. Verify real tests and source-bound receipts before marking any item completed.
