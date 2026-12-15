# BOT12 SG01 — existing device-resident GEMV binding identified

Date: 2026-12-06  Branch: codex/nc-vulkan-certification

Device GEMV ALREADY EXISTS (reuse, do not rewrite):
  VulkanCompute::TryGemvFromLease(name, type, input, output, rows, cols)
    (vulkan_compute.cpp:5940)
    -> resolves weight device buffer by NAME: leaseByName_[name] -> deviceLeases_[lease].buf
    -> DispatchGemvQuantFromDevice(type, wbuf, wbuf.size, input, output, rows, cols)
  Tiled: DispatchGemvQuantTiled(... rowStart, tileRows) (cpp:5963).

MISSING LINK (stageLogical device-native):
  Currently stageLogical (GpuForward.cpp:365-394) acquires HOST + memcpy -> storage.data().
  Device path must: AcquireRange(StorageDomain::Device) -> handle.deviceSpans
    -> assemble spans into a contiguous device buffer (existing setDeviceAssembler /
       AssembleDeviceBuffer) -> register that device lease by name (leaseByName_)
    -> TryGemvFromLease consumes it. Retain lease through completion; ReleaseRange after.

NEXT (SG03/SG08/SG18/SG20): add a device-span staging helper that assembles+registers
  by name and returns an ownership-bearing handle; switch stageLogical to Device for
  GPU consumers; keep host branch for CPU.
