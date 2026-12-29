#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

struct alignas(16) RGIE_GPU_CERT_REPORT {
    uint32_t Magic;
    uint32_t Version;
    uint32_t HardwareGpuCount;
    uint32_t DualGpuCertified;
    uint32_t VulkanValidated;
    uint32_t SplitBasisPoints;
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

struct alignas(16) DEEP2_EXEC_CONTEXT {
    uint32_t ContextMagic;
    uint32_t StructSize;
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

extern "C" uint32_t RGIECertifySingleAndDualGpu(RGIE_GPU_CERT_REPORT* report);
extern "C" uint32_t RGIEComputeSplitBasisPoints(uint64_t primaryVram, uint64_t secondaryVram);
extern "C" uint32_t RGIEUniversalDeep2HostExecute(DEEP2_EXEC_CONTEXT* ctx);

static uint32_t g_callback_invoked = 0;

static uint32_t TestDeep2Callback(DEEP2_EXEC_CONTEXT* ctx) {
    g_callback_invoked = 1;
    assert(ctx->ActiveGpuCount >= 1);
    assert(ctx->HardwareFingerprint != 0);
    assert(ctx->PrimaryVramQuota > 0);
    return 0;
}

int main() {
    static_assert(sizeof(RGIE_GPU_CERT_REPORT) == 128, "Report size must be 128B");
    static_assert(sizeof(DEEP2_EXEC_CONTEXT) == 128, "Context size must be 128B");

    // 1. Verify 32 GiB + 16 GiB math -> 6666 bps
    const uint32_t bps = RGIEComputeSplitBasisPoints(32ULL << 30, 16ULL << 30);
    assert(bps == 6666);

    // 2. Live hardware probe via DXGI 1.1 & Vulkan
    RGIE_GPU_CERT_REPORT report{};
    DEEP2_EXEC_CONTEXT ctx{};
    ctx.ContextMagic = 0x58433244u; // 'D2CX'
    ctx.StructSize = sizeof(DEEP2_EXEC_CONTEXT);
    ctx.GpuCertReportPtr = reinterpret_cast<uint64_t>(&report);
    ctx.StreamCallbackPtr = reinterpret_cast<uint64_t>(&TestDeep2Callback);

    const uint32_t rc = RGIEUniversalDeep2HostExecute(&ctx);
    assert(rc == 0);
    assert(g_callback_invoked == 1);
    assert(report.Magic == 0x32434752u);

    // 3. Verify 32-bit XOR parity over first 18 DWORDs
    const auto* dwords = reinterpret_cast<const uint32_t*>(&report);
    uint32_t xor_check = 0;
    for (int i = 0; i < 18; ++i) {
        xor_check ^= dwords[i];
    }
    assert(xor_check == report.ParityChecksum);

    std::printf(
        "PASS: GPUs=%u DualCert=%u VkValid=%u SplitBps=%u PriVRAM=%lluMB SecVRAM=%lluMB Fingerprint=0x%016llX\n",
        report.HardwareGpuCount,
        report.DualGpuCertified,
        report.VulkanValidated,
        report.SplitBasisPoints,
        report.PrimaryVramBytes / (1024ULL * 1024ULL),
        report.SecondaryVramBytes / (1024ULL * 1024ULL),
        report.CombinedFingerprint);
    return 0;
}