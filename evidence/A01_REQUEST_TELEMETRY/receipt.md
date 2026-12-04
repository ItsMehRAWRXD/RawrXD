# A01 — Request-Scoped Numerical-Summary Telemetry

Date: 2026-12-04
HEAD (pre-commit): cd122a94a8
Model: llama3.2-3b-Q2_K.gguf
Prompt: "Write a short paragraph about the history of computing." (T04: "Hello", 1 token)
Driver: build-n02/deep2_production_generate_verify.exe (rebuilt 2026-12-04)
Fixtures: build-n02/deep2_argmax_summary_fixtures.exe
Device: AMD Radeon AI PRO R9700 (GPU0, 1002:7551) + RX 7800 XT (GPU1, 1002:747E)

## Architecture

- Request-local `SummaryRequestCounters reqSummary` (stack in generate()); per-token
  accounting is race-free across concurrent requests (no reset race).
- `lastReqSummary_` compatibility snapshot published once at request end under a
  short telemetry-only `reqSummaryMutex_` (success + both catch paths).
- Versioned capacity-aware export `Deep2_GetRequestSummaryCounters(engine, out, cap)`
  requires cap>=12; no write on null/cap<12.
- GPU full-logit attribution uses `gpuFwd_.opSubmits` delta across computeLogits
  (a real GPU GEMV readback), NOT mere Vulkan availability.

## T01 — CPU negative control (32 tokens) PASS
REQ_SUMMARY attempts=0 completions=0 dispatch_failures=0 rejections=0 publications=0
  logical_bytes=0 full_logit=0 full_logit_bytes=0 legacy=0 cpu=32
  unexpected_legacy=0 unexpected_cpu=0
CPU_NEGATIVE_CONTROL=PASS

## T02 — Native-disabled GPU (RAWRXD_DISABLE_NATIVE_GREEDY=1, 32 tokens) PASS
REQ_SUMMARY attempts=0 completions=0 dispatch_failures=0 rejections=0 publications=0
  logical_bytes=0 full_logit=32 full_logit_bytes=16416768 legacy=0 cpu=0
  unexpected_legacy=0 unexpected_cpu=0
Native summary attempts=0; actual GPU full-logit transfers=32 (16416768 = 32*128256*4).
Intentional legacy NOT classified as unexpected. Token seq matches T03.
NATIVE_DISABLE_CONTROL=PASS

## T03 — Native R9700 (32 tokens) PASS
REQ_SUMMARY attempts=32 completions=32 dispatch_failures=0 rejections=0 publications=32
  logical_bytes=640 full_logit=0 full_logit_bytes=0 legacy=0 cpu=0
  unexpected_legacy=0 unexpected_cpu=0
TOKENS: 578 14646 1288 2997 520 3325 220 18 3230 13970 4455 477 12678 430 527 9959
R9700_NATIVE=PASS

## T04 — Production-path numerical rejection (1 token, forced reject) PASS
REQ_SUMMARY attempts=1 completions=1 dispatch_failures=0 rejections=1 publications=0
  logical_bytes=20 full_logit=1 full_logit_bytes=513024 legacy=0 cpu=0
  unexpected_legacy=0 unexpected_cpu=0
Successful readback accounted 20 logical bytes despite rejection; no publication.
(Global SUMMARY_COUNTERS logical_bytes=0 because it derives from publications,
demonstrating why request-scoped logical bytes are authoritative.)
REJECTION_READBACK_BYTES=PASS

## T06 — Transfer attribution invariant
opSubmits delta across computeLogits corresponds 1:1 to a completed GPU GEMV
device->host readback (tryVulkanGEMV bumps opSubmits only on a completed dispatch).
Verified: T02 full_logit=32 (native disabled, GPU transformer + GPU lm_head),
T03 full_logit=0 (native summary path avoids computeLogits), T04 full_logit=1
(rejected native -> GPU fallback). No unrelated GPU submissions counted as vocab
readbacks. TRANSFER_ATTRIBUTION=PASS

## T07 — Numerical fixtures
NUMERICAL_FIXTURES pass=20 fail=0 (20 total) NUMERICAL_FIXTURES_PASS

## T05 — Request lifecycle (partial)
- Request-local counters guarantee per-request reset (no shared reset).
- Export rejects null engine / cap<12 without writing (code-enforced).
- Concurrent request-specific attribution via last-completed snapshot is
  best-effort only; authoritative concurrent receipt retrieval is A02 scope.
REQUEST_COUNTER_RESET=PASS (architectural)
CONCURRENT_ATTRIBUTION=PENDING (A02)

## Limitations
- lastReqSummary_ is a single-slot compatibility snapshot, not a per-request
  registry; concurrent in-flight requests are not individually retrievable via
  the export (request-local counters remain correct; retrieval is A02).
- T04 rejection is forced via RAWRXD_TEST_FORCE_SUMMARY_REJECT (test-only, inert
  by default) after a genuine GPU readback.

A01_RUNTIME=PASS (T01,T02,T03,T04,T06,T07)
A01_COMMIT=PENDING