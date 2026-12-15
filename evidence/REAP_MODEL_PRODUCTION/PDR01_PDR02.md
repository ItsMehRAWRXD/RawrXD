# PDR01/PDR02 — Package-direct device residency instrumentation + measured failure

Date: 2026-12-04
HEAD: 5520b0d237

## PDR01 — Source instrumentation (committed)
Env-gated (RAWRXD_PKG_TRACE=1), bounded one-line/call, no per-element logging:
- PackagePhysicalBackend::ReadDevice (vwa/PackagePhysicalBackend.hpp):
  logs off/n/lease/ok.
- VulkanCompute::AssembleDeviceBuffer (vulkan_compute.cpp):
  stages precheck/plan_gap/plan_ok/alloc_fail/alloc_ok/submitted/wait_done with rc.
- PackageReader::decodeRangeToDevice (ReapSelfContainedCodec.hpp):
  why=no_decoder_or_oversize/items_empty/decode_into_device_fail/ok + gpuDecAsync/gpuUpload.

## PDR02 — Measured reproduction (TinyLlama .reapsc, --tokens 2/4, 20-25s)
Observed (E:\reap_prod\pkg_trace2.txt):
  [PKG_DRT] off=119801216 n=430080  why=ok gpuDecAsync=1 gpuUpload=0
  [PKG_DRT] off=115082624 n=2359296 why=ok gpuDecAsync=1 gpuUpload=0
  [PKG_READDEV] off=117441920 n=2359296 lease=-1 ok=0
  [PKG_READDEV] off=114787712 n=294912  lease=-1 ok=0
  (NO [PKG_ASSEMBLE] lines at all)

## Measured root-cause localization (evidence-based, NOT a fabricated fix)
- Entropy device-range resolution (decodeRangeToDevice) SUCCEEDS: why=ok,
  gpuDecoderAsync_=1. => The GPU entropy decoder is NOT the universal failure
  for these ranges (consistent with the CPU range-decode PASS).
- ReadDevice returns lease=-1 (ok=0) AFTER spans are produced, and
  AssembleDeviceBuffer's [PKG_ASSEMBLE] trace never fires.
  => First incomplete operation = DEVICE LEASE ACQUISITION in the
     deviceAssembler -> VulkanCompute::AssembleDeviceBuffer path
     (candidate contracts: pickBackend() null, precheck segs empty, or the
      synchronous 30s vkWaitForFences at vulkan_compute.cpp:6147 timing out
      under residency contention).
- gpuUpload_=0 => mixedCodec (non-entropy) records also fail at
  `if(!gpuUpload_) return false`.
- Process does not exit within 20-25s (stall), consistent with a completion/
  residency stall rather than a clean error return.

CLASSIFICATION (provisional, pending PDR03 device fixture):
  GPU_COMPLETION_STALL / RESIDENCY_STARVATION in AssembleDeviceBuffer lease
  acquisition. NOT entropy reconstruction, NOT a universal decoder failure.

## Not yet done (do not claim)
- PDR03 isolated device-range fixture against the real AssembleDeviceBuffer.
- PDR04 measured root-cause fix (need to confirm which AssembleDeviceBuffer
  contract fails: pickBackend vs precheck vs 30s wait).
- PDR05-PDR08.

PDR01_INSTRUMENTATION=COMMITTED
PDR02_MEASURED=FIRST_INCOMPLETE=AssembleDeviceBuffer lease acquisition (ReadDevice lease=-1 after DRT ok)
ROOT_CAUSE_FIX=PENDING (PDR03/PDR04)