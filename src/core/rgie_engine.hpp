#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <cstdint>
#include "ResidencyManager.hpp"

namespace rawrxd::rgie {

// ==============================================================================
// Batch 2 ABI Structures (rgie_gpu_dual_cert.asm & rgie_universal_deep2_host.asm)
// ==============================================================================
struct alignas(16) RGIE_GPU_CERT_REPORT {
    uint32_t Magic;               // 'RGC2' (0x32434752)
    uint32_t Version;             // 2
    uint32_t HardwareGpuCount;
    uint32_t DualGpuCertified;
    uint32_t VulkanValidated;
    uint32_t SplitBasisPoints;    // 0..10000
    uint64_t PrimaryVramBytes;
    uint64_t SecondaryVramBytes;
    uint64_t TotalVramBytes;
    uint64_t CombinedFingerprint;
    uint32_t PrimaryVendorId;
    uint32_t PrimaryDeviceId;
    uint32_t SecondaryVendorId;
    uint32_t SecondaryDeviceId;
    uint32_t ParityChecksum;
    uint32_t StatusCode;
    uint8_t  Reserved[48];
};
static_assert(sizeof(RGIE_GPU_CERT_REPORT) == 128, "RGIE_GPU_CERT_REPORT must be 128 bytes");

struct alignas(16) DEEP2_EXEC_CONTEXT {
    uint32_t ContextMagic;        // 'D2CX' (0x58433244)
    uint32_t StructSize;          // 128
    uint64_t ModelSlicePtr;
    uint64_t ModelSliceBytes;
    uint64_t OutputBufferPtr;
    uint64_t OutputBufferBytes;
    uint64_t GpuCertReportPtr;
    uint64_t StreamCallbackPtr;
    uint32_t ActiveGpuCount;
    uint32_t DualGpuActive;
    uint32_t SplitBasisPoints;
    uint32_t LastStatusCode;
    uint64_t HardwareFingerprint;
    uint64_t PrimaryVramQuota;
    uint64_t SecondaryVramQuota;
    uint8_t  Reserved[32];
};
static_assert(sizeof(DEEP2_EXEC_CONTEXT) == 128, "DEEP2_EXEC_CONTEXT must be 128 bytes");

// ==============================================================================
// Batch 3 ABI Structures (rgie_beacon_bridge.asm & rgie_model_quant.asm)
// ==============================================================================
enum BeaconState : uint32_t {
    BEACON_STATE_IDLE     = 0,
    BEACON_STATE_ACTIVE   = 1,
    BEACON_STATE_PRESSURE = 2
};

struct alignas(16) BEACON_TELEMETRY_SNAPSHOT {
    uint32_t CurrentState;
    uint32_t SplitBasisPoints;
    uint64_t ActiveRamCeiling;
    uint64_t IdleRamCeiling;
    uint64_t CurrentRamCeiling;
    uint64_t PrimaryVramStage;
    uint64_t SecondaryVramStage;
    uint64_t PurgeCount;
    uint64_t PurgedBytesTotal;
};
static_assert(sizeof(BEACON_TELEMETRY_SNAPSHOT) == 64, "BEACON_TELEMETRY_SNAPSHOT must be 64 bytes");

// ==============================================================================
// Batch 4 ABI Structures (rgie_vulkan_streamer.asm & rgie_layer_slice_slicer.asm)
// ==============================================================================
struct alignas(16) RGIE_VK_STREAM_CONFIG {
    uint64_t VkDevice;
    uint64_t VkQueue;
    uint64_t CmdBufSlot0;
    uint64_t CmdBufSlot1;
    uint64_t FenceSlot0;
    uint64_t FenceSlot1;
    uint64_t StagingBufSlot0;
    uint64_t StagingBufSlot1;
    uint64_t StagingMappedSlot0;
    uint64_t StagingMappedSlot1;
    uint64_t DeviceDstBuffer;
    uint64_t SlotCapacityBytes;
    uint64_t PfnGetDeviceProcAddr;
    uint64_t Reserved;
};
static_assert(sizeof(RGIE_VK_STREAM_CONFIG) == 112, "RGIE_VK_STREAM_CONFIG must be 112 bytes");

struct alignas(16) RGIE_LAYER_WINDOW {
    uint64_t MappedBasePtr;
    uint64_t UserSlicePtr;
    uint64_t AlignedOffset;
    uint64_t AlignedLength;
    uint64_t RequestedOffset;
    uint64_t RequestedLength;
};
static_assert(sizeof(RGIE_LAYER_WINDOW) == 48, "RGIE_LAYER_WINDOW must be 48 bytes");

// ==============================================================================
// Batch 5 ABI Structures (rgie_monitor_driven_scheduler.asm & rgie_hid_zero_storage_seed.asm)
// ==============================================================================
struct alignas(16) RGIE_SCHEDULER_METRICS {
    uint32_t DisplayWidth;
    uint32_t DisplayHeight;
    uint32_t RefreshHz;
    uint32_t DwmActive;
    uint64_t QpcFrequency;
    uint64_t FramePeriodTicks;
    uint64_t ComputeBudgetTicks;
    uint64_t FrameStartTick;
    uint64_t CompletedFrames;
    uint64_t BudgetOverruns;
};
static_assert(sizeof(RGIE_SCHEDULER_METRICS) == 64, "RGIE_SCHEDULER_METRICS must be 64 bytes");

enum HidControlFlags : uint32_t {
    CTRL_FLAG_ABORT_REQUESTED   = 0x00000001u,
    CTRL_FLAG_INTERACTIVE_BOOST = 0x00000002u,
    CTRL_FLAG_POINTER_MOVED     = 0x00000004u
};

// ==============================================================================
// Batch 6 ABI Structures (rgie_instruction_synth.asm & rgie_abi_trampoline.asm)
// ==============================================================================
struct alignas(16) RGIE_SYNTH_KERNEL {
    uint64_t CodePagePtr;
    uint64_t CodeByteLength;
    uint64_t UnrollFactor;
    uint32_t IsExecutable;
    uint32_t Reserved;
};
static_assert(sizeof(RGIE_SYNTH_KERNEL) == 32, "RGIE_SYNTH_KERNEL must be 32 bytes");

} // namespace rawrxd::rgie

// ==============================================================================
// External Zero-CRT x64 MASM64 Exports
// ==============================================================================
extern "C" {
    // Batch 2
    uint32_t RGIECertifySingleAndDualGpu(rawrxd::rgie::RGIE_GPU_CERT_REPORT* pCertReport128);
    uint32_t RGIEComputeSplitBasisPoints(uint64_t primaryVram, uint64_t secondaryVram);
    uint64_t RGIEComputeAdapterFingerprint(uint32_t vendorId, uint32_t deviceId, uint64_t vramBytes, uint64_t luid);
    uint32_t RGIEUniversalDeep2HostExecute(rawrxd::rgie::DEEP2_EXEC_CONTEXT* pCtx);

    // Batch 3
    void     RGIEBeaconInit(uint64_t activeRamBytes, uint64_t idleRamBytes, uint64_t totalVramBytes, uint32_t splitBasisPoints);
    uint64_t RGIEBeaconSignalState(uint32_t newState);
    void     RGIEBeaconQueryBudget(rawrxd::rgie::BEACON_TELEMETRY_SNAPSHOT* pSnapshot64);
    uint32_t RGIEBeaconPurgeRange(void* pBaseAddr, uint64_t byteLength);
    float    RGIEFmaDotProductEvictF32(const float* pWeights, const float* pActivations, uint64_t elementCount);
    float    RGIEFmaDotProductHoldF32(const float* pWeights, const float* pActivations, uint64_t elementCount);

    // Batch 4
    uint32_t RGIEVerifyProcessIntegrity(void* pTargetCodeAddr);
    void     RGIENonTemporalCopy(void* pDstAligned32, const void* pSrc, uint64_t byteCount);
    uint32_t RGIEVulkanStreamerInit(const rawrxd::rgie::RGIE_VK_STREAM_CONFIG* pCfg);
    uint32_t RGIEVulkanStreamDoubleBuffered(const void* pHostSrc, uint64_t dstVramOffset, uint64_t totalBytes);
    void     RGIEVulkanStreamerShutdown();
    uint32_t RGIELayerSlicerOpen(const wchar_t* pWideModelPath, uint64_t* pOutFileSize);
    uint32_t RGIELayerSlicerMapWindow(uint64_t byteOffset, uint64_t byteLength, rawrxd::rgie::RGIE_LAYER_WINDOW* pOutWindow);
    uint32_t RGIELayerSlicerUnmapWindow(rawrxd::rgie::RGIE_LAYER_WINDOW* pWindow, uint32_t trimWorkingSet);
    void     RGIELayerSlicerClose();

    // Batch 5
    uint32_t RGIESchedulerInit(uint32_t budgetPermille);
    uint64_t RGIESchedulerBeginFrame();
    uint32_t RGIESchedulerHasFrameBudget();
    uint32_t RGIESchedulerEndFrameSync(uint32_t waitForScanout);
    void     RGIESchedulerGetMetrics(rawrxd::rgie::RGIE_SCHEDULER_METRICS* pOutMetrics64);
    void     RGIESchedulerShutdown();
    uint64_t RGIEHidSeedInit();
    uint64_t RGIEHidHarvestEntropy64();
    uint32_t RGIEHidPollInteractiveControl();
    void     RGIEHidSeedScrubAndShutdown();

    // Batch 6
    uint32_t RGIESynthCreateFmaKernel(uint32_t unroll8Count, rawrxd::rgie::RGIE_SYNTH_KERNEL* pOutKernel);
    float    RGIESynthExecuteFmaKernel(const rawrxd::rgie::RGIE_SYNTH_KERNEL* pKernel, const float* pWeights, const float* pActs, uint64_t blockCount);
    uint32_t RGIESynthDestroyFmaKernel(rawrxd::rgie::RGIE_SYNTH_KERNEL* pKernel);
    uint32_t RGIEAbiInvokeVerified4(void* pTargetFn, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t* pOutReturnValue);
}