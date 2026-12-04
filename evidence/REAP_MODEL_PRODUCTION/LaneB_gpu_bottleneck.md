# Lane B GPU bottleneck + SPRINT 11 3/3 packaging

Date: 2026-12-04
HEAD: 3de4798699

## Background forward (bgp_241aa478e001BDalvfvZtV9qiV) — RESOLVED as BLOCKED
- Ran `reapself forward tinyllama.reapsc --tokens 1` with RAWRXD_PKG_TRACE=1.
- Elapsed 6.4 min, process CPU 0.3s => the process is BLOCKED (not computing).
- All device ranges report why=ok gpuUpload=1 (mixed-codec defect fixed); the
  forward never completes the first token (TOKENS_DECODED=0).
- Stopped the hung process.

## GPU_BOTTLENECK (measured, evidence-bounded)
- `VulkanCompute::UploadDeviceLease` (vulkan_compute.cpp:6174) records a copy into
  fusedCmd_ (asynchronous) BUT per call it createBuffer()s a NEW device-local dst
  buffer AND a host-visible staging buffer, then AcquireDeviceLease(dst).
- During the first-token layer loop these leases are not consumed/released, so the
  mixed-codec path allocates hundreds of device buffers (one per range) without
  reclamation => VRAM/allocator pressure; createBuffer blocks in the driver.
- CPU 0.3s / 6.4min confirms a driver/allocator block, not slow compute.
- This matches the known REAPSELF allocator-contention / synchronization class.
- REQUIRED CORRECTION (not yet applied): bounded staging-buffer reuse + batching +
  completion-driven lease reclamation (DrainPendingAssemblyReclaim) + Beaconism
  predictive residency, using the existing async ticket/lease infrastructure.
  NOT longer timeouts, NOT permanent CPU fallback, NOT global serialization.

## SPRINT 11 — adaptive REAPSELF packages 3/3 (all byte-exact, external_backing=false)
| Artifact | package bytes | tensors | blocks | verified==decoded bytes | peak WS |
|----------|---------------|---------|--------|-------------------------|---------|
| 629 MB  | 621,664,647   | 201 | 751  | 627,494,912  | ~85.7 MiB |
| 750 MB  | 748,449,190   | 201 | 831  | 748,273,664  | ~90.9 MiB |
| 1139 MB | 1,110,445,702 | 201 | 1206 | 1,137,397,760 | ~116 MiB |
- All: SELF_CONTAINED_EXACT, verified_bytes == decoded_bytes (100% round-trip),
  external_backing_used=false, weights_copied=false.
- Byte-exact packaging != numerical protection certification; != semantic quality.
- Packaged via GGUF intermediate; DIRECT plan->package (no GGUF) is the remaining gap.

## Not PASS (do not mark)
- MIXED_CODEC_GPU_PARITY byte-exact device readback: not compared.
- PACKAGE_DIRECT_FIRST_TOKEN / 32 / 128 / 512: blocked on allocator contention.
- DIRECT_ADAPTIVE_PACKAGING (no intermediate GGUF): not implemented.