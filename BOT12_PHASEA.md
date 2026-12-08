# BOT12 Phase A — tensor-acquisition decision traced

Date: 2026-12-06  Branch: codex/nc-vulkan-certification

ACQUISITION_CALLER = forward weight resolution -> PackagePhysicalBackend::Read
  (vwa/PackagePhysicalBackend.hpp:42-47) -> reader_.readLogicalRange (HOST/CPU)
ACQUISITION_SOURCE_LOCATION = src/deep2/vwa/PackagePhysicalBackend.hpp:46
HOST_SELECTION_REASON = base PhysicalBackend interface exposes ONLY host Read();
  device ReadDevice()/ReadDeviceSpans() (lines 66/84 -> decodeRangeToDevice) are
  PackagePhysicalBackend-derived-only and NOT invoked by the forward.
DEVICE_SELECTION_REASON = inactive (no device-aware acquisition in base contract).
HOST_RANGE_CALLS = active (readLogicalRange)
DEVICE_RANGE_CALLS = 0 (decodeRangeToDevice/assembleRangeDevice never called)
GPU_ENTROPY_ATTEMPTS = 0 (confirmed)

FIX (BOT12-05/06/08): make the Vulkan GEMV weight consumer device-aware — downcast
  to PackagePhysicalBackend and acquire via ReadDeviceSpans (decodeRangeToDevice,
  device leases) for GPU consumers, keeping Read() host for CPU. Enforce strict-GPU
  explicit failure when device acquisition unavailable.
