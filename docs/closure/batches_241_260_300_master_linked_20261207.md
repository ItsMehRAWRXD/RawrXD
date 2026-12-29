# B241–B260: 10 primary plus 10 kicker batches of 15

Status: all 300 tasks UNCHECKED. Master: docs/closure/31_batch_465_target_ledger_20261207.md. These are acceptance tasks, not proof of implementation. Source changes require executable regression, physical Windows/AMD evidence when relevant and exact SHA receipts; promotion disabled.

Blockers: Deep2 #151 conflict; Beaconism #242/#245 memory and lifetime; REAPSELF entropy and ownership; real launcher GUI, agent workspace containment, release artifact attestation.

## Primary B241
- [ ] **B241.01** 01.01 Prove package-only reconstruction with original GGUF absent | proof: source SHA, test result, runtime receipt
- [ ] **B241.02** 01.02 Confirm RAW and ZERO codec byte parity | proof: source SHA, test result, runtime receipt
- [ ] **B241.03** 01.03 Confirm CONSTANT and REPEAT codec byte parity | proof: source SHA, test result, runtime receipt
- [ ] **B241.04** 02.01 Capture CPU reference prefill logits | proof: source SHA, test result, runtime receipt
- [ ] **B241.05** 02.02 Capture native prefill logits | proof: source SHA, test result, runtime receipt
- [ ] **B241.06** 02.03 Report first-divergent token/op | proof: source SHA, test result, runtime receipt
- [ ] **B241.07** 03.01 Enforce generation-qualified admission/release | proof: source SHA, test result, runtime receipt
- [ ] **B241.08** 03.02 Reject stale/double lease release | proof: source SHA, test result, runtime receipt
- [ ] **B241.09** 03.03 Coalesce same-tensor concurrent acquisitions | proof: source SHA, test result, runtime receipt
- [ ] **B241.10** 04.01 Use actual immutable file-backed tensor bytes | proof: source SHA, test result, runtime receipt
- [ ] **B241.11** 04.02 Enforce transactional patch publication | proof: source SHA, test result, runtime receipt
- [ ] **B241.12** 04.03 Reconstruct base before patch reapply | proof: source SHA, test result, runtime receipt
- [ ] **B241.13** 05.01 Preserve dirty-state across failed save | proof: source SHA, test result, runtime receipt
- [ ] **B241.14** 05.02 Restore active tab selection on load failure | proof: source SHA, test result, runtime receipt
- [ ] **B241.15** 05.03 Validate all tab identity boundaries | proof: source SHA, test result, runtime receipt

## Primary B242
- [ ] **B242.01** 06.01 Parse-check release verification scripts | proof: source SHA, test result, runtime receipt
- [ ] **B242.02** 06.02 Reject certification without source SHA | proof: source SHA, test result, runtime receipt
- [ ] **B242.03** 06.03 Verify receipt-to-source identity | proof: source SHA, test result, runtime receipt
- [ ] **B242.04** 07.01 Enumerate R9700 and RX7800XT physical adapters | proof: source SHA, test result, runtime receipt
- [ ] **B242.05** 07.02 Verify PCI and vendor identity | proof: source SHA, test result, runtime receipt
- [ ] **B242.06** 07.03 Validate Q4_K packed block geometry | proof: source SHA, test result, runtime receipt
- [ ] **B242.07** 08.01 Discover SSM architecture in model metadata | proof: source SHA, test result, runtime receipt
- [ ] **B242.08** 08.02 Map input projection tensor shapes | proof: source SHA, test result, runtime receipt
- [ ] **B242.09** 08.03 Implement depthwise causal conv1d | proof: source SHA, test result, runtime receipt
- [ ] **B242.10** 09.01 Validate expert count and active-expert metadata | proof: source SHA, test result, runtime receipt
- [ ] **B242.11** 09.02 Compare router top-k indices | proof: source SHA, test result, runtime receipt
- [ ] **B242.12** 09.03 Verify expert weight quantization | proof: source SHA, test result, runtime receipt
- [ ] **B242.13** 10.01 Freeze CPU range-coder golden vectors | proof: source SHA, test result, runtime receipt
- [ ] **B242.14** 10.02 Validate Fenwick update arithmetic | proof: source SHA, test result, runtime receipt
- [ ] **B242.15** 10.03 Match Fenwick rescale threshold | proof: source SHA, test result, runtime receipt

## Primary B243
- [ ] **B243.01** 11.01 Record exact physical GPU identities | proof: source SHA, test result, runtime receipt
- [ ] **B243.02** 11.02 Assign layers by available VRAM | proof: source SHA, test result, runtime receipt
- [ ] **B243.03** 11.03 Enforce per-device residency limits | proof: source SHA, test result, runtime receipt
- [ ] **B243.04** 12.01 Choose deterministic scalar baseline | proof: source SHA, test result, runtime receipt
- [ ] **B243.05** 12.02 Validate Q4_K unpacking | proof: source SHA, test result, runtime receipt
- [ ] **B243.06** 12.03 Validate Q6_K unpacking | proof: source SHA, test result, runtime receipt
- [ ] **B243.07** 13.01 Reset KV metadata on new request | proof: source SHA, test result, runtime receipt
- [ ] **B243.08** 13.02 Reject overflow at max position | proof: source SHA, test result, runtime receipt
- [ ] **B243.09** 13.03 Isolate concurrent session KV | proof: source SHA, test result, runtime receipt
- [ ] **B243.10** 14.01 Parse tokenizer metadata safely | proof: source SHA, test result, runtime receipt
- [ ] **B243.11** 14.02 Validate vocabulary size | proof: source SHA, test result, runtime receipt
- [ ] **B243.12** 14.03 Preserve architecture special tokens | proof: source SHA, test result, runtime receipt
- [ ] **B243.13** 15.01 Identify supported dense GPT model | proof: source SHA, test result, runtime receipt
- [ ] **B243.14** 15.02 Identify Llama/Qwen attention | proof: source SHA, test result, runtime receipt
- [ ] **B243.15** 15.03 Identify Nemotron hybrid blocks | proof: source SHA, test result, runtime receipt

## Primary B244
- [ ] **B244.01** 16.01 Bind loopback server lifecycle | proof: source SHA, test result, runtime receipt
- [ ] **B244.02** 16.02 Implement model listing | proof: source SHA, test result, runtime receipt
- [ ] **B244.03** 16.03 Validate completion request JSON | proof: source SHA, test result, runtime receipt
- [ ] **B244.04** 17.01 Discover local provider endpoint | proof: source SHA, test result, runtime receipt
- [ ] **B244.05** 17.02 Validate model listing schema | proof: source SHA, test result, runtime receipt
- [ ] **B244.06** 17.03 Select provider model | proof: source SHA, test result, runtime receipt
- [ ] **B244.07** 18.01 Validate tool schema | proof: source SHA, test result, runtime receipt
- [ ] **B244.08** 18.02 Check tool permission policy | proof: source SHA, test result, runtime receipt
- [ ] **B244.09** 18.03 Bind authorized model endpoint | proof: source SHA, test result, runtime receipt
- [ ] **B244.10** 19.01 Launch debug adapter process | proof: source SHA, test result, runtime receipt
- [ ] **B244.11** 19.02 Attach when advertised | proof: source SHA, test result, runtime receipt
- [ ] **B244.12** 19.03 Set and clear breakpoints | proof: source SHA, test result, runtime receipt
- [ ] **B244.13** 20.01 Create native child process | proof: source SHA, test result, runtime receipt
- [ ] **B244.14** 20.02 Apply requested cwd | proof: source SHA, test result, runtime receipt
- [ ] **B244.15** 20.03 Inject environment block | proof: source SHA, test result, runtime receipt

## Primary B245
- [ ] **B245.01** 21.01 Load HTTPS site | proof: source SHA, test result, runtime receipt
- [ ] **B245.02** 21.02 Handle certificate errors | proof: source SHA, test result, runtime receipt
- [ ] **B245.03** 21.03 Navigate forward/back | proof: source SHA, test result, runtime receipt
- [ ] **B245.04** 22.01 Capture fresh screen frame | proof: source SHA, test result, runtime receipt
- [ ] **B245.05** 22.02 Authenticate capture session | proof: source SHA, test result, runtime receipt
- [ ] **B245.06** 22.03 Enforce user action permissions | proof: source SHA, test result, runtime receipt
- [ ] **B245.07** 23.01 Locate canonical Sunshine implementation | proof: source SHA, test result, runtime receipt
- [ ] **B245.08** 23.02 Identify build target | proof: source SHA, test result, runtime receipt
- [ ] **B245.09** 23.03 Link native IDE command | proof: source SHA, test result, runtime receipt
- [ ] **B245.10** 24.01 Version ROM format | proof: source SHA, test result, runtime receipt
- [ ] **B245.11** 24.02 Bind source model SHA | proof: source SHA, test result, runtime receipt
- [ ] **B245.12** 24.03 Enumerate stored tensors | proof: source SHA, test result, runtime receipt
- [ ] **B245.13** 25.01 Define supported emulated targets | proof: source SHA, test result, runtime receipt
- [ ] **B245.14** 25.02 Load canonical emulator implementation | proof: source SHA, test result, runtime receipt
- [ ] **B245.15** 25.03 Implement memory address model | proof: source SHA, test result, runtime receipt

## Primary B246
- [ ] **B246.01** 26.01 Select GGUF path | proof: source SHA, test result, runtime receipt
- [ ] **B246.02** 26.02 Enumerate GGUF shards | proof: source SHA, test result, runtime receipt
- [ ] **B246.03** 26.03 Select REAP package | proof: source SHA, test result, runtime receipt
- [ ] **B246.04** 27.01 Resolve original tensor by model SHA | proof: source SHA, test result, runtime receipt
- [ ] **B246.05** 27.02 Validate patch type | proof: source SHA, test result, runtime receipt
- [ ] **B246.06** 27.03 Validate patch range | proof: source SHA, test result, runtime receipt
- [ ] **B246.07** 28.01 Initialize native TTS backend | proof: source SHA, test result, runtime receipt
- [ ] **B246.08** 28.02 Enumerate installed voices | proof: source SHA, test result, runtime receipt
- [ ] **B246.09** 28.03 Select requested voice | proof: source SHA, test result, runtime receipt
- [ ] **B246.10** 29.01 Define config schema/version | proof: source SHA, test result, runtime receipt
- [ ] **B246.11** 29.02 Load persisted settings | proof: source SHA, test result, runtime receipt
- [ ] **B246.12** 29.03 Apply environment overrides | proof: source SHA, test result, runtime receipt
- [ ] **B246.13** 30.01 Record branch head SHA | proof: source SHA, test result, runtime receipt
- [ ] **B246.14** 30.02 Deduplicate redundant CI triggers | proof: source SHA, test result, runtime receipt
- [ ] **B246.15** 30.03 Compile clean Win32 Release | proof: source SHA, test result, runtime receipt

## Primary B247
- [ ] **B247.01** 31.01 Record model loading cold time | proof: source SHA, test result, runtime receipt
- [ ] **B247.02** 31.02 Record REAPSELF package loading time | proof: source SHA, test result, runtime receipt
- [ ] **B247.03** 31.03 Measure cold prefill TPS | proof: source SHA, test result, runtime receipt
- [ ] **B247.04** 01.04 Confirm DICTIONARY reference bounds | proof: source SHA, test result, runtime receipt
- [ ] **B247.05** 01.05 Confirm BITPACK and DELTA parity | proof: source SHA, test result, runtime receipt
- [ ] **B247.06** 01.06 Confirm RLE and LZ parity | proof: source SHA, test result, runtime receipt
- [ ] **B247.07** 02.04 Verify Q4_K lm_head GEMV parity | proof: source SHA, test result, runtime receipt
- [ ] **B247.08** 02.05 Verify Q6_K dequant/GEMV parity | proof: source SHA, test result, runtime receipt
- [ ] **B247.09** 02.06 Verify MXFP4 router/expert parity | proof: source SHA, test result, runtime receipt
- [ ] **B247.10** 03.04 Preserve pinned residency through eviction | proof: source SHA, test result, runtime receipt
- [ ] **B247.11** 03.05 Bound prefetch queue and cancellation | proof: source SHA, test result, runtime receipt
- [ ] **B247.12** 03.06 Drain shutdown futures before destruction | proof: source SHA, test result, runtime receipt
- [ ] **B247.13** 04.04 Check patch toggle and removal rollback | proof: source SHA, test result, runtime receipt
- [ ] **B247.14** 04.05 Bound base-plus-patch-plus-staging memory | proof: source SHA, test result, runtime receipt
- [ ] **B247.15** 04.06 Resolve real native backend entrypoints | proof: source SHA, test result, runtime receipt

## Primary B248
- [ ] **B248.01** 05.04 Recover UTF-8 and unsaved document sessions | proof: source SHA, test result, runtime receipt
- [ ] **B248.02** 05.05 Test canonical GUI launcher from clean checkout | proof: source SHA, test result, runtime receipt
- [ ] **B248.03** 05.06 Run Win32 terminal lifecycle smoke | proof: source SHA, test result, runtime receipt
- [ ] **B248.04** 06.04 Check artifact length, checksum and mutation | proof: source SHA, test result, runtime receipt
- [ ] **B248.05** 06.05 Preserve failed-job logs | proof: source SHA, test result, runtime receipt
- [ ] **B248.06** 06.06 Generate CTest JUnit artifacts | proof: source SHA, test result, runtime receipt
- [ ] **B248.07** 07.04 Verify Q4_K block-wise dot products | proof: source SHA, test result, runtime receipt
- [ ] **B248.08** 07.05 Validate Q6_K scales and zero points | proof: source SHA, test result, runtime receipt
- [ ] **B248.09** 07.06 Compare Vulkan GEMV output to scalar CPU | proof: source SHA, test result, runtime receipt
- [ ] **B248.10** 08.04 Verify convolution padding boundaries | proof: source SHA, test result, runtime receipt
- [ ] **B248.11** 08.05 Verify recurrent scan state | proof: source SHA, test result, runtime receipt
- [ ] **B248.12** 08.06 Handle state reset on new request | proof: source SHA, test result, runtime receipt
- [ ] **B248.13** 09.04 Implement safe expert GEMV dispatch | proof: source SHA, test result, runtime receipt
- [ ] **B248.14** 09.05 Verify routing permutation | proof: source SHA, test result, runtime receipt
- [ ] **B248.15** 09.06 Implement bounded dispatch batching | proof: source SHA, test result, runtime receipt

## Primary B249
- [ ] **B249.01** 10.04 Verify initial range-code bytes | proof: source SHA, test result, runtime receipt
- [ ] **B249.02** 10.05 Verify cumulative model lookup | proof: source SHA, test result, runtime receipt
- [ ] **B249.03** 10.06 Verify bitstream termination | proof: source SHA, test result, runtime receipt
- [ ] **B249.04** 11.04 Avoid duplicate tensor uploads | proof: source SHA, test result, runtime receipt
- [ ] **B249.05** 11.05 Bind KV buffers to owning device | proof: source SHA, test result, runtime receipt
- [ ] **B249.06** 11.06 Synchronize cross-device transfers | proof: source SHA, test result, runtime receipt
- [ ] **B249.07** 12.04 Validate MXFP4 decoding | proof: source SHA, test result, runtime receipt
- [ ] **B249.08** 12.05 Verify norm operations | proof: source SHA, test result, runtime receipt
- [ ] **B249.09** 12.06 Verify attention score and softmax | proof: source SHA, test result, runtime receipt
- [ ] **B249.10** 13.04 Validate prefill-to-decode handoff | proof: source SHA, test result, runtime receipt
- [ ] **B249.11** 13.05 Test per-token KV append | proof: source SHA, test result, runtime receipt
- [ ] **B249.12** 13.06 Test attention over cached keys | proof: source SHA, test result, runtime receipt
- [ ] **B249.13** 14.04 Handle Harmony and plain templates | proof: source SHA, test result, runtime receipt
- [ ] **B249.14** 14.05 Verify token-to-byte decode | proof: source SHA, test result, runtime receipt
- [ ] **B249.15** 14.06 Handle split UTF-8 sequences | proof: source SHA, test result, runtime receipt

## Primary B250
- [ ] **B250.01** 15.04 Identify GPT-OSS MoE | proof: source SHA, test result, runtime receipt
- [ ] **B250.02** 15.05 Identify SSM/Mamba topology | proof: source SHA, test result, runtime receipt
- [ ] **B250.03** 15.06 Validate tensor-name mapping | proof: source SHA, test result, runtime receipt
- [ ] **B250.04** 16.04 Validate chat template selection | proof: source SHA, test result, runtime receipt
- [ ] **B250.05** 16.05 Stream valid SSE events | proof: source SHA, test result, runtime receipt
- [ ] **B250.06** 16.06 Handle cancellation/disconnect | proof: source SHA, test result, runtime receipt
- [ ] **B250.07** 17.04 Forward generation request | proof: source SHA, test result, runtime receipt
- [ ] **B250.08** 17.05 Receive streaming SSE | proof: source SHA, test result, runtime receipt
- [ ] **B250.09** 17.06 Handle empty chunks | proof: source SHA, test result, runtime receipt
- [ ] **B250.10** 18.04 Track per-agent conversation | proof: source SHA, test result, runtime receipt
- [ ] **B250.11** 18.05 Constrain tool recursion | proof: source SHA, test result, runtime receipt
- [ ] **B250.12** 18.06 Capture stdout/stderr separately | proof: source SHA, test result, runtime receipt
- [ ] **B250.13** 19.04 Verify conditional breakpoint handling | proof: source SHA, test result, runtime receipt
- [ ] **B250.14** 19.05 Step over | proof: source SHA, test result, runtime receipt
- [ ] **B250.15** 19.06 Step into | proof: source SHA, test result, runtime receipt

## Kicker B251
- [ ] **B251.01** 20.04 Write stdin reliably | proof: source SHA, test result, runtime receipt
- [ ] **B251.02** 20.05 Capture stdout | proof: source SHA, test result, runtime receipt
- [ ] **B251.03** 20.06 Capture stderr | proof: source SHA, test result, runtime receipt
- [ ] **B251.04** 21.04 Expose DOM title | proof: source SHA, test result, runtime receipt
- [ ] **B251.05** 21.05 Expose DOM body | proof: source SHA, test result, runtime receipt
- [ ] **B251.06** 21.06 Implement limited JS bridge | proof: source SHA, test result, runtime receipt
- [ ] **B251.07** 22.04 Reject stale screenshot | proof: source SHA, test result, runtime receipt
- [ ] **B251.08** 22.05 Preserve monitor geometry | proof: source SHA, test result, runtime receipt
- [ ] **B251.09** 22.06 Calibrate DPI scaling | proof: source SHA, test result, runtime receipt
- [ ] **B251.10** 23.04 Expose configuration surface | proof: source SHA, test result, runtime receipt
- [ ] **B251.11** 23.05 Start and stop engine safely | proof: source SHA, test result, runtime receipt
- [ ] **B251.12** 23.06 Validate capture/display pipeline | proof: source SHA, test result, runtime receipt
- [ ] **B251.13** 24.04 Preserve reconstruction metadata | proof: source SHA, test result, runtime receipt
- [ ] **B251.14** 24.05 Validate physical offsets | proof: source SHA, test result, runtime receipt
- [ ] **B251.15** 24.06 Verify ROM manifest checksum | proof: source SHA, test result, runtime receipt

## Kicker B252
- [ ] **B252.01** 25.04 Implement CPU/device register abstraction | proof: source SHA, test result, runtime receipt
- [ ] **B252.02** 25.05 Decode valid instructions | proof: source SHA, test result, runtime receipt
- [ ] **B252.03** 25.06 Trap invalid instructions | proof: source SHA, test result, runtime receipt
- [ ] **B252.04** 26.04 Select REAPSELF package | proof: source SHA, test result, runtime receipt
- [ ] **B252.05** 26.05 Select ROM image | proof: source SHA, test result, runtime receipt
- [ ] **B252.06** 26.06 Validate container metadata | proof: source SHA, test result, runtime receipt
- [ ] **B252.07** 27.04 Bound patch allocation | proof: source SHA, test result, runtime receipt
- [ ] **B252.08** 27.05 Apply patch transactionally | proof: source SHA, test result, runtime receipt
- [ ] **B252.09** 27.06 Rollback after read failure | proof: source SHA, test result, runtime receipt
- [ ] **B252.10** 28.04 Normalize UTF-8 input | proof: source SHA, test result, runtime receipt
- [ ] **B252.11** 28.05 Handle punctuation and pauses | proof: source SHA, test result, runtime receipt
- [ ] **B252.12** 28.06 Stream synthesized samples | proof: source SHA, test result, runtime receipt
- [ ] **B252.13** 29.04 Apply CLI precedence | proof: source SHA, test result, runtime receipt
- [ ] **B252.14** 29.05 Reject invalid GPU selection | proof: source SHA, test result, runtime receipt
- [ ] **B252.15** 29.06 Validate model paths | proof: source SHA, test result, runtime receipt

## Kicker B253
- [ ] **B253.01** 30.04 Compile independent C++17 tests | proof: source SHA, test result, runtime receipt
- [ ] **B253.02** 30.05 Register complete CTest suite | proof: source SHA, test result, runtime receipt
- [ ] **B253.03** 30.06 Retain JUnit and failure logs | proof: source SHA, test result, runtime receipt
- [ ] **B253.04** 31.04 Measure warm prefill TPS | proof: source SHA, test result, runtime receipt
- [ ] **B253.05** 31.05 Measure sustained decode TPS | proof: source SHA, test result, runtime receipt
- [ ] **B253.06** 31.06 Record RAM/VRAM peak | proof: source SHA, test result, runtime receipt
- [ ] **B253.07** 01.07 Prove range-entropy decoder exactness | proof: source SHA, test result, runtime receipt
- [ ] **B253.08** 01.08 Verify GPU Fenwick decoder against CPU on every record | proof: source SHA, test result, runtime receipt
- [ ] **B253.09** 01.09 Reject corrupt record before output publication | proof: source SHA, test result, runtime receipt
- [ ] **B253.10** 02.07 Complete SSM causal convolution | proof: source SHA, test result, runtime receipt
- [ ] **B253.11** 02.08 Complete SSM recurrent update | proof: source SHA, test result, runtime receipt
- [ ] **B253.12** 02.09 Complete gated attention parity | proof: source SHA, test result, runtime receipt
- [ ] **B253.13** 03.07 Verify reentrant observer callbacks | proof: source SHA, test result, runtime receipt
- [ ] **B253.14** 03.08 Account RAM alignment and mapped bytes | proof: source SHA, test result, runtime receipt
- [ ] **B253.15** 03.09 Account external GPU reservations | proof: source SHA, test result, runtime receipt

## Kicker B254
- [ ] **B254.01** 04.07 Exclude archived linker stubs | proof: source SHA, test result, runtime receipt
- [ ] **B254.02** 04.08 Validate model architecture metadata | proof: source SHA, test result, runtime receipt
- [ ] **B254.03** 04.09 Connect canonical REAP ROM loader | proof: source SHA, test result, runtime receipt
- [ ] **B254.04** 05.07 Run DAP launch/step/stop smoke | proof: source SHA, test result, runtime receipt
- [ ] **B254.05** 05.08 Verify browser HTTPS and DOM | proof: source SHA, test result, runtime receipt
- [ ] **B254.06** 05.09 Verify workspace indexing and file search | proof: source SHA, test result, runtime receipt
- [ ] **B254.07** 06.07 Build Win32 native Release cleanly | proof: source SHA, test result, runtime receipt
- [ ] **B254.08** 06.08 Build Linux reference closure targets | proof: source SHA, test result, runtime receipt
- [ ] **B254.09** 06.09 Detect unresolved symbols and no-op stubs | proof: source SHA, test result, runtime receipt
- [ ] **B254.10** 07.07 Bound shader dispatch dimensions | proof: source SHA, test result, runtime receipt
- [ ] **B254.11** 07.08 Reject zero-size dispatch | proof: source SHA, test result, runtime receipt
- [ ] **B254.12** 07.09 Test 5632-to-32000 lm_head geometry | proof: source SHA, test result, runtime receipt
- [ ] **B254.13** 08.07 Reject state dimension overflow | proof: source SHA, test result, runtime receipt
- [ ] **B254.14** 08.08 Support chunked prefill | proof: source SHA, test result, runtime receipt
- [ ] **B254.15** 08.09 Support token-by-token decode | proof: source SHA, test result, runtime receipt

## Kicker B255
- [ ] **B255.01** 09.07 Synchronize expert output reduction | proof: source SHA, test result, runtime receipt
- [ ] **B255.02** 09.08 Recover from injected device loss | proof: source SHA, test result, runtime receipt
- [ ] **B255.03** 09.09 Quarantine only failing GPU | proof: source SHA, test result, runtime receipt
- [ ] **B255.04** 10.07 Validate GPU block offsets | proof: source SHA, test result, runtime receipt
- [ ] **B255.05** 10.08 Reject truncated block transfer | proof: source SHA, test result, runtime receipt
- [ ] **B255.06** 10.09 Handle GPU decoder cancellation | proof: source SHA, test result, runtime receipt
- [ ] **B255.07** 11.07 Track command-buffer ownership | proof: source SHA, test result, runtime receipt
- [ ] **B255.08** 11.08 Test draft/target split | proof: source SHA, test result, runtime receipt
- [ ] **B255.09** 11.09 Test device-specific quarantine | proof: source SHA, test result, runtime receipt
- [ ] **B255.10** 12.07 Verify RoPE positions | proof: source SHA, test result, runtime receipt
- [ ] **B255.11** 12.08 Verify MoE router and expert GEMV | proof: source SHA, test result, runtime receipt
- [ ] **B255.12** 12.09 Verify SSM state updates | proof: source SHA, test result, runtime receipt
- [ ] **B255.13** 13.07 Test cache layout across GQA heads | proof: source SHA, test result, runtime receipt
- [ ] **B255.14** 13.08 Handle cancellation cleanup | proof: source SHA, test result, runtime receipt
- [ ] **B255.15** 13.09 Handle unload/reload cleanup | proof: source SHA, test result, runtime receipt

## Kicker B256
- [ ] **B256.01** 14.07 Reject invalid continuation bytes | proof: source SHA, test result, runtime receipt
- [ ] **B256.02** 14.08 Handle cancellation mid-codepoint | proof: source SHA, test result, runtime receipt
- [ ] **B256.03** 14.09 Apply EOS and stop sequences | proof: source SHA, test result, runtime receipt
- [ ] **B256.04** 15.07 Validate head count and GQA factors | proof: source SHA, test result, runtime receipt
- [ ] **B256.05** 15.08 Validate layer index bounds | proof: source SHA, test result, runtime receipt
- [ ] **B256.06** 15.09 Validate FFN dimensions | proof: source SHA, test result, runtime receipt
- [ ] **B256.07** 16.07 Enforce concurrent request admission | proof: source SHA, test result, runtime receipt
- [ ] **B256.08** 16.08 Reject oversized payloads | proof: source SHA, test result, runtime receipt
- [ ] **B256.09** 16.09 Bound worker threads | proof: source SHA, test result, runtime receipt
- [ ] **B256.10** 17.07 Handle malformed JSON chunks | proof: source SHA, test result, runtime receipt
- [ ] **B256.11** 17.08 Cancel in-flight request | proof: source SHA, test result, runtime receipt
- [ ] **B256.12** 17.09 Reconnect after transport loss | proof: source SHA, test result, runtime receipt
- [ ] **B256.13** 18.07 Return exact process exit code | proof: source SHA, test result, runtime receipt
- [ ] **B256.14** 18.08 Apply tool-call timeout | proof: source SHA, test result, runtime receipt
- [ ] **B256.15** 18.09 Cancel spawned commands | proof: source SHA, test result, runtime receipt

## Kicker B257
- [ ] **B257.01** 19.07 Step out | proof: source SHA, test result, runtime receipt
- [ ] **B257.02** 19.08 Pause and continue | proof: source SHA, test result, runtime receipt
- [ ] **B257.03** 19.09 Inspect stack frames | proof: source SHA, test result, runtime receipt
- [ ] **B257.04** 20.07 Report exact exit code | proof: source SHA, test result, runtime receipt
- [ ] **B257.05** 20.08 Support Unicode output | proof: source SHA, test result, runtime receipt
- [ ] **B257.06** 20.09 Cancel active command | proof: source SHA, test result, runtime receipt
- [ ] **B257.07** 21.07 Prevent cross-origin leakage | proof: source SHA, test result, runtime receipt
- [ ] **B257.08** 21.08 Cancel navigation | proof: source SHA, test result, runtime receipt
- [ ] **B257.09** 21.09 Handle offline mode | proof: source SHA, test result, runtime receipt
- [ ] **B257.10** 22.07 Support multi-monitor coordinates | proof: source SHA, test result, runtime receipt
- [ ] **B257.11** 22.08 Connect actual vision model | proof: source SHA, test result, runtime receipt
- [ ] **B257.12** 22.09 Generate structured observation | proof: source SHA, test result, runtime receipt
- [ ] **B257.13** 23.07 Validate input routing | proof: source SHA, test result, runtime receipt
- [ ] **B257.14** 23.08 Constrain network exposure | proof: source SHA, test result, runtime receipt
- [ ] **B257.15** 23.09 Authenticate sessions | proof: source SHA, test result, runtime receipt

## Kicker B258
- [ ] **B258.01** 24.07 Reject corrupt ROM input | proof: source SHA, test result, runtime receipt
- [ ] **B258.02** 24.08 Support stream-only ROM loader | proof: source SHA, test result, runtime receipt
- [ ] **B258.03** 24.09 Map ROM architecture | proof: source SHA, test result, runtime receipt
- [ ] **B258.04** 25.07 Validate resource bounds | proof: source SHA, test result, runtime receipt
- [ ] **B258.05** 25.08 Test deterministic execution | proof: source SHA, test result, runtime receipt
- [ ] **B258.06** 25.09 Expose step/run/pause API | proof: source SHA, test result, runtime receipt
- [ ] **B258.07** 26.07 Validate tokenizer compatibility | proof: source SHA, test result, runtime receipt
- [ ] **B258.08** 26.08 Determine architecture | proof: source SHA, test result, runtime receipt
- [ ] **B258.09** 26.09 Choose CPU/Vulkan backend | proof: source SHA, test result, runtime receipt
- [ ] **B258.10** 27.07 Reconstruct immutable base | proof: source SHA, test result, runtime receipt
- [ ] **B258.11** 27.08 Avoid patch ordering drift | proof: source SHA, test result, runtime receipt
- [ ] **B258.12** 27.09 Invalidate CPU cache | proof: source SHA, test result, runtime receipt
- [ ] **B258.13** 28.07 Cancel synthesis | proof: source SHA, test result, runtime receipt
- [ ] **B258.14** 28.08 Reject empty text | proof: source SHA, test result, runtime receipt
- [ ] **B258.15** 28.09 Handle lost output device | proof: source SHA, test result, runtime receipt

## Kicker B259
- [ ] **B259.01** 29.07 Validate server endpoints | proof: source SHA, test result, runtime receipt
- [ ] **B259.02** 29.08 Migrate old configuration | proof: source SHA, test result, runtime receipt
- [ ] **B259.03** 29.09 Inventory Carmilla cipher algorithm | proof: source SHA, test result, runtime receipt
- [ ] **B259.04** 30.07 Enumerate linked native symbols | proof: source SHA, test result, runtime receipt
- [ ] **B259.05** 30.08 Identify reachable no-op stubs | proof: source SHA, test result, runtime receipt
- [ ] **B259.06** 30.09 Replace production placeholders | proof: source SHA, test result, runtime receipt
- [ ] **B259.07** 31.07 Record GPU submissions per token | proof: source SHA, test result, runtime receipt
- [ ] **B259.08** 31.08 Measure cache hit ratio | proof: source SHA, test result, runtime receipt
- [ ] **B259.09** 31.09 Measure reconstruction throughput | proof: source SHA, test result, runtime receipt
- [ ] **B259.10** 01.10 Bound transient scratch workspace | proof: source SHA, test result, runtime receipt
- [ ] **B259.11** 01.11 Enforce host-only Beaconism admission in memoryless mode | proof: source SHA, test result, runtime receipt
- [ ] **B259.12** 01.12 Release generation-qualified reservations on every exit | proof: source SHA, test result, runtime receipt
- [ ] **B259.13** 02.10 Enable safe native Vulkan MoE routing | proof: source SHA, test result, runtime receipt
- [ ] **B259.14** 02.11 Prove persistent KV read/write ownership | proof: source SHA, test result, runtime receipt
- [ ] **B259.15** 02.12 Verify multistep prefill-to-decode parity | proof: source SHA, test result, runtime receipt

## Kicker B260
- [ ] **B260.01** 03.10 Reject device-unsafe placement after quarantine | proof: source SHA, test result, runtime receipt
- [ ] **B260.02** 03.11 Recover only drained device generations | proof: source SHA, test result, runtime receipt
- [ ] **B260.03** 03.12 Track cross-GPU ownership and transfers | proof: source SHA, test result, runtime receipt
- [ ] **B260.04** 04.10 Connect native emulator execution | proof: source SHA, test result, runtime receipt
- [ ] **B260.05** 04.11 Verify MASM symbol ownership | proof: source SHA, test result, runtime receipt
- [ ] **B260.06** 04.12 Connect GPU tensor consumption | proof: source SHA, test result, runtime receipt
- [ ] **B260.07** 05.10 Verify model selector and backend discovery | proof: source SHA, test result, runtime receipt
- [ ] **B260.08** 05.11 Verify agent tool permissions and cancellation | proof: source SHA, test result, runtime receipt
- [ ] **B260.09** 05.12 Connect Sunshine lifecycle to IDE | proof: source SHA, test result, runtime receipt
- [ ] **B260.10** 06.10 Build independently reproducible package | proof: source SHA, test result, runtime receipt
- [ ] **B260.11** 06.11 Inventory shipping binary dependencies | proof: source SHA, test result, runtime receipt
- [ ] **B260.12** 06.12 Capture dual-GPU hardware receipts | proof: source SHA, test result, runtime receipt
- [ ] **B260.13** 07.10 Isolate first divergent reduction op | proof: source SHA, test result, runtime receipt
- [ ] **B260.14** 07.11 Validate accumulator precision | proof: source SHA, test result, runtime receipt
- [ ] **B260.15** 07.12 Test descriptor lifetime across dispatch | proof: source SHA, test result, runtime receipt

