# SPRINT 11 — Adaptive REAPSELF packaging (produced + verified)

Date: 2026-12-04
HEAD: ff408635ec

## Direct packaging of the adaptive 750MB artifact
1. `rawr-reap wrap tinyllama-firstgen-adaptive-750mb.gguf --output tinyllama-adaptive-750mb.manifest.reap.json`
   -> WRAPPED, 201 tensors, 1 shard, weights_copied=false
2. `rawr-reap selfcontained tinyllama-adaptive-750mb.manifest.reap.json --output tinyllama-adaptive-750mb.reapsc`
   -> SELF_CONTAINED_EXACT

## Package facts (measured)
- package: E:\reap_prod\tinyllama\tinyllama-adaptive-750mb.reapsc
- package_bytes (actual file): 748,449,190
- tensors: 201
- blocks: 831
- decoded_bytes: 748,273,664 (== adaptive GGUF payload)
- verified_bytes: 748,273,664 (ALL bytes round-trip verified during packaging)
- payload_bytes: 747,413,031
- package_bytes_estimate: 747,443,626
- block_bytes: 1,048,576
- peak_working_set_bytes: 95,367,168 (~95 MiB, bounded)
- external_backing_used: false
- weights_copied: false

## Notes
- The package is byte-exact self-verified (verified_bytes == decoded_bytes).
- external_backing_used=false confirms no GGUF is required at package runtime.
- This packages the already-produced adaptive GGUF; a DIRECT (GGUF-free) adaptive
  packager that consumes the rate-distortion plan + BF16 source is the remaining
  SPRINT 11 ideal (larger refactor). The three adaptive GGUF artifacts
  (629/750/1139 MB) are all available to package the same way.
- Standalone GPU forward (Lane B first token) still in progress in background;
  mixed-codec per-range reconstruction + upload is the measured first-token bottleneck.