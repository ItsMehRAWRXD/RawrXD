# BOT12 DL12 — existing lease registration API

Date: 2026-12-06  Branch: codex/nc-vulkan-certification

DL12 (lease registration) = FOUND (reuse, no direct map mutation):
  VulkanCompute::RegisterLease(name, lease)  (vulkan_compute.cpp:5895)
    - synchronized (leaseNameMu_), handles replacement (releases old).
  VulkanCompute::ReleaseLease(name)          (cpp:5911)
  VulkanCompute::ClearNamedLeases()          (cpp:5923)
  TryGemvFromLease resolves weight by name via leaseByName_.

stageLogicalDevice (DL01) design using existing components:
  1. AcquireRange(StorageDomain::Device, deviceId) -> handle.deviceSpans.
  2. If single span covers whole weight -> use its lease directly (DL08).
     Else if spans share allocation/contiguous -> coalesce (DL09).
     Else -> assemble via existing device assembler (ReadDevice/assembleRangeDevice) (DL10).
  3. RegisterLease(weightName, lease) (DL12) -> TryGemvFromLease resolves it (DL15).
  4. Retain through GEMV completion; ReleaseLease(name) after (DL17/19).
  No host memcpy/storage (DL11/DL18).
