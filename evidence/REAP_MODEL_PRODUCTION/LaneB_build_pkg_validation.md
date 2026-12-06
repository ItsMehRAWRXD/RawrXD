# Lane B/C checkpoint — build + independent package validation

Date: 2026-12-04
HEAD: cf3f35ec07

## Build
- `cmake --build build-n02 --target rawr-reap` -> PASS (172/173, linked rawr-reap.exe).
- Committed state (instrumentation + gpuUpload_ default + PKG traces) builds clean.

## Device-range differential (CPU selfcontained-read-range, deterministic)
Original package tinyllama.reapsc:
  off=114787712 rc=0; off=115082624 rc=0; off=117441920 rc=0; off=119801216 rc=0 (4/4)
Adaptive 750MB package tinyllama-adaptive-750mb.reapsc (INDEPENDENT read, not build-time):
  off=114787712 rc=0; off=117441920 rc=0; off=119801216 rc=0 (3/3 real tensor ranges)
  (off=0 rc=4 is the GGUF header region, not a tensor logical range -> expected)
=> Adaptive REAPSELF package is independently decodable without external backing.

## GPU first-token — architecturally blocked (unchanged)
- Root cause refined: in fused_ mode UploadDeviceLease DEFERS copies into fusedCmd_
  (submitted later). The first-token layer loop uploads all 22 layers' tensors before
  any execution => device-buffer + staging accumulation => VRAM spike blocks createBuffer
  (measured 0.3s CPU / 6.4min = driver block).
- Correct fix is FORWARD-LEVEL: submit/flush fusedCmd_ per layer (or bound in-flight
  uploads) using existing async ticket/lease infra. NOT applied here: requires iterative
  GPU verification (each attempt hangs minutes) and must not risk unverifiable Vulkan
  changes, global serialization, permanent CPU fallback, or duplicate backends.

## Not PASS
- MIXED_CODEC_GPU_PARITY byte-exact device readback: not compared.
- PACKAGE_DIRECT_FIRST_TOKEN / 32 / 128 / 512: blocked.
- DIRECT_ADAPTIVE_PACKAGING (no intermediate GGUF): not implemented.
- SEMANTIC_HARNESS / SEMANTIC_QUALITY: not implemented/measured.