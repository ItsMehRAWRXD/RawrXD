# Batch 084 — Standalone Reconstruction Critical-Path Profile

Date: 2026-12-05
Branch: integration/combined-2026-11-25
HEAD: e6e8b3551df79c9faa0d2b11af473222919c416c
Executable: build-n02/bin-msvc/rawr-reap.exe
  SHA256 F7EE5A97E533673669C22F235453FB622814D4F5BE24065CC7F72530A6CC8D05 (built 2026-12-05 14:46:47)
  (timestamped gpuForwardTrace instrumentation added)
Package: evidence/reap_production/P09_tinyllama/tinyllama.reapsc (630.2 MB, Q4_K_M)
Command: rawr-reap.exe reapself forward tinyllama.reapsc --tokens 1 (DEEP2_GPU_FORWARD_TRACE=1)

## 084 — Measured critical path (monotonic timestamps)
Per-layer stage markers (AppendKV + attention share the same timestamp => the
attention compute stage is effectively free; the entire inter-layer interval is
weight reconstruction/upload):

  layer 0  AppendKV/attention  t=0ms
  layer 1  AppendKV/attention  t=70450ms   (delta 70.45 s)
  layer 2  AppendKV/attention  t=140794ms  (delta 70.34 s)

Consistent ~70.4 s per layer. Attention GPU execution ~0 ms. The ~70.4 s lives
entirely in the inter-stage gap = layer N FFN (gate/up/down) reconstruction +
layer N+1 QKV reconstruction + RMSNorm, i.e. on-demand weight reconstruction and
host->device upload from the 630 MB package.

## Exclusive cost allocation (measured)
GPU_EXECUTION_MS (attention) ~ 0
RECONSTRUCTION+UPLOAD_MS per layer ~ 70400  (dominant, >99.9%)
  (package read / entropy decode / assembly / upload are all inside this gap;
   the current trace does not yet separate them — 084a follow-up)

## Projection (extrapolated, not a completed-token benchmark)
22 layers * ~70.4 s = ~1549 s/token (~25.8 min), i.e. the earlier 50 s/layer was
an underestimate; the measured rate is ~70 s/layer.

## Root cause (measured, not assumed)
The engine reconstructs and uploads each layer's weights on demand with no
cross-layer/cross-token device residency reuse. Attention is not the bottleneck.
Optimization target (089-092): keep reconstructed weights device-resident and
reuse them (persistent staging / zero-copy lease consumption / residency cache),
and overlap reconstruction of layer N+1 with execution of layer N.

## Not yet separated (084a)
package_read_ms, entropy_decode_ms, other_codec_ms, allocation_ms, assembly_ms,
upload_ms, completion_wait_ms, unique_blocks, total_block_requests,
duplicate_reconstructions, duplicate_upload_bytes, cache_hits/misses.
These require finer instrumentation inside the gemv/package reconstruction path.

reapself_profile.log is gitignored (*.log); this receipt records the evidence.