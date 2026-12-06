# REAPSELF bottleneck — measured amplification + path divergence (BOT12)

Date: 2026-12-06  Branch: codex/nc-vulkan-certification
Package: tinyllama-adaptive-629mb-v2.reapsc (592.9 MB)

MEASURED (RAWRXD_REAPSELF_STATS=1, bounded reapself forward):
  block_requests=3 unique_decodes=3 decode_events=3 redecode=0 repeated=0
  cache_hits=0  => RECONSTRUCTION_AMPLIFICATION = 1.00x (NO repeated decode)
  entropy_attempts=0 entropy_completions=0 entropy_fallbacks=0
  => GPU ASYNC ENTROPY DECODER IS NOT USED in the standalone forward path.

CONCLUSION:
  - BOT01/03/04 (repeated decode / revalidation / GPU-fail-CPU) RULED OUT (amp=1.00x).
  - BOT12 CONFIRMED: standalone reapself forward uses the HOST readLogicalRange
    (CPU decode) path, NOT the device decodeRangeToDevice + gpuDecoderAsync path.
    entropy_attempts=0 proves SubmitEntropyAsync is never called here.
  - The ~70 s/layer is therefore the CPU/host reconstruction path latency, not
    GPU kernel time and not repeated work.

NEXT (089-092 + BOT12):
  - Route the standalone forward through decodeRangeToDevice (device-resident
    leases + gpuDecoderAsync) so entropy_attempts>0 and GPU decode is exercised.
  - THEN measure GPU kernel vs fence-wait vs alloc with timestamps to see if the
    entropy kernel itself is the remaining cost.
  - Persistent staging/pool reuse + batch submit + overlap only AFTER the device
    path is actually taken.
