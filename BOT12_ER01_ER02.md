# BOT12 Sprint 01 — ER01/ER02 residency contracts inspected

Date: 2026-12-06  Branch: codex/nc-vulkan-certification
Resolver: ElasticResidencyManager::AcquireRange (ElasticResidencyManager.cpp:230-282)

RangeRequest (ElasticResidencyManager.hpp:279):
  tensorName, byteOffset, byteLength, alignment(=4096)
  => NO storage domain, NO device identity, NO execution policy.
RangeHandle (hpp:284):
  leaseId, cpuPtr (HOST), byteOffset, byteLength, ready
  => HOST-ONLY; no device span/lease.
AcquireRange (cpp:230-282):
  VirtualAlloc/aligned_alloc HOST buffer -> physicalBackend_->Read (HOST, line 258)
  -> RangeHandle.cpuPtr = host data. No device path.

GAP (ER07-ER13): add storageDomain+deviceId to RangeRequest; add device lease/spans
  to RangeHandle; in AcquireRange, when storageDomain==Device &&
  HasNativeDeviceAcquisition(), call ReadDeviceSpans and publish a device-backed
  handle; keep host Read for CPU; strict-native fail-closed.
