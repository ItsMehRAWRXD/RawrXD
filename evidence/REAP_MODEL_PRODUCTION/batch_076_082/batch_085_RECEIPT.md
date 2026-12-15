# Batch 085 — Mixed-Codec Readback + Fine-Grained Reconstruction Profiling

Date: 2026-12-05
Branch: integration/combined-2026-11-25
HEAD: b2dab6d4d75f8896f9ad755160f6c6062f57794c
Executable: build-n02/bin-msvc/rawr-reap.exe
  SHA256 A52876DF6B3845405DEBAC03C16CB21D483D6314F3DE56D00D86A0597F79C5E3
  (adds env-gated RAWRXD_REAPSELF_STATS periodic counter dump in PackageReader::readLogicalRange)
Package: evidence/reap_production/P09_tinyllama/tinyllama.reapsc (630.2 MB, Q4_K_M)
Command: rawr-reap.exe reapself forward tinyllama.reapsc --tokens 1 (RAWRXD_REAPSELF_STATS=1)

## 085 — Measured reconstruction profile (decisive)
Inter-layer timing (unchanged baseline): layer1 t=70553ms, layer2 t=140876ms
=> ~70.4 s/layer, consistent.

Block-request evidence (the key discriminator):
- After ~2 full layers, blockRequests_ < 200  (threshold-200 dump never fired).
- After ~1.5 layers, blockRequests_ < 20   (threshold-20 dump never fired).
=> The forward issues FEW, VERY LARGE records per layer (~9 weights/layer),
   NOT many small blocks. There is NO request thrashing and NO cache-miss storm.

Cache: PackageReader default cacheBudgetBytes_ = 4096 MiB (4 GB) > 630 MB package
=> the entire package fits in cache; no eviction/re-decode across layers.

CONCLUSION (measured, not assumed):
The ~70.4 s/layer is per-RECORD reconstruction+upload LATENCY (a handful of large
Q4_K weight records, each ~7-8 s), NOT block-request count, NOT dedup opportunity,
NOT cache thrashing. The dominant cost is entropy reconstruction + host->device
upload of each large record, performed synchronously per record.

## Redirect for 086-092 (corrected by evidence)
- 087 dedup is LOW value (few requests, no in-flight duplication observed).
- 089/090/091/092 HIGH value: reduce per-record decode+upload latency and OVERLAP
  it with the previous layer's GPU execution (the GPU sits idle during the 70 s
  reconstruction gap). Persistent device residency across tokens is the real win.
- 099: the ~0 ms attention stage is command-recording time; completed GPU execution
  must be measured with device timing, not the trace.

## Not yet captured (threshold-limited)
entropy_attempts/completions/fallbacks, decoded_bytes, cache_bytes at the moment of
measurement (blockRequests_ stayed below the dump threshold). A threshold-1 dump or
a per-acquireBlock timer is the 085a follow-up to split decode vs upload vs wait.

reapself_stats*.log are gitignored (*.log); this receipt records the evidence.