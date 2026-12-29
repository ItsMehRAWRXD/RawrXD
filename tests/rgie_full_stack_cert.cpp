#include "rgie_engine.hpp"
#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <vector>

using namespace rawrxd::core;
using namespace rawrxd::rgie;

namespace {

struct PipelineState {
    ResidencyManager* residency = nullptr;
    RGIE_GPU_CERT_REPORT* gpu_report = nullptr;
    const wchar_t* model_path = nullptr;
    uint32_t stages_passed = 0;
    float last_dot_product = 0.0f;
};

uint32_t Deep2IntegratedCallback(DEEP2_EXEC_CONTEXT* ctx) {
    auto* state = reinterpret_cast<PipelineState*>(ctx->OutputBufferPtr);
    if (!state || !state->residency) {
        return 9001;
    }

    // Stage 3: Beaconism policy activation scaled by certified dual/single-GPU VRAM split
    RGIEBeaconInit(
        2ULL * 1024ULL * 1024ULL * 1024ULL,
        128ULL * 1024ULL * 1024ULL,
        state->gpu_report->TotalVramBytes,
        ctx->SplitBasisPoints);
    if (RGIEBeaconSignalState(BEACON_STATE_ACTIVE) != (2ULL * 1024ULL * 1024ULL * 1024ULL)) {
        return 9002;
    }
    state->stages_passed |= (1u << 2);

    // Stage 4: Acquire unaligned tensor slice via C++20 ResidencyManager + ASM 64 KiB Layer Slicer
    SliceLease lease = state->residency->AcquireSync(101, 4096, 1024 * sizeof(float), true);
    if (lease.status != ResidencyStatus::Ok || !lease.data) {
        return 9003;
    }

    uint64_t file_sz = 0;
    if (RGIELayerSlicerOpen(state->model_path, &file_sz) != 0 || file_sz == 0) {
        return 9004;
    }
    RGIE_LAYER_WINDOW win{};
    if (RGIELayerSlicerMapWindow(4096, 1024 * sizeof(float), &win) != 0) {
        RGIELayerSlicerClose();
        return 9005;
    }
    if (std::memcmp(lease.data, reinterpret_cast<const void*>(win.UserSlicePtr), 1024 * sizeof(float)) != 0) {
        RGIELayerSlicerUnmapWindow(&win, 1);
        RGIELayerSlicerClose();
        return 9006;
    }
    state->stages_passed |= (1u << 3);

    // Stage 5: Non-temporal AVX2 copy (vmovntdq) + W^X runtime synthesized FMA kernel
    void* aligned_weights = ::VirtualAlloc(nullptr, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!aligned_weights) {
        return 9007;
    }
    RGIENonTemporalCopy(aligned_weights, reinterpret_cast<const void*>(win.UserSlicePtr), 1024 * sizeof(float));

    std::vector<float> activations(1024, 1.0f);
    RGIE_SYNTH_KERNEL synth{};
    if (RGIESynthCreateFmaKernel(4, &synth) != 0) {
        ::VirtualFree(aligned_weights, 0, MEM_RELEASE);
        return 9008;
    }

    const float dot_synth = RGIESynthExecuteFmaKernel(
        &synth,
        static_cast<const float*>(aligned_weights),
        activations.data(),
        1024 / 32);

    // Switch Beacon to IDLE and verify post-FMA CLFLUSHOPT dot product matches W^X kernel
    RGIEBeaconSignalState(BEACON_STATE_IDLE);
    const float dot_evict = RGIEFmaDotProductEvictF32(
        static_cast<const float*>(aligned_weights),
        activations.data(),
        1024);

    if (std::fabs(dot_synth - dot_evict) > 1e-2f) {
        RGIESynthDestroyFmaKernel(&synth);
        ::VirtualFree(aligned_weights, 0, MEM_RELEASE);
        return 9009;
    }
    state->last_dot_product = dot_synth;
    RGIESynthDestroyFmaKernel(&synth);
    state->stages_passed |= (1u << 4);

    // Stage 6: Purge physical RAM range & release slice leases
    if (RGIEBeaconPurgeRange(aligned_weights, 65536) != 0) {
        ::VirtualFree(aligned_weights, 0, MEM_RELEASE);
        return 9010;
    }
    ::VirtualFree(aligned_weights, 0, MEM_RELEASE);
    RGIELayerSlicerUnmapWindow(&win, 1);
    RGIELayerSlicerClose();
    state->residency->ReleaseSlice(101, true);
    state->residency->PurgeAllUnpinned();
    state->stages_passed |= (1u << 5);

    return 0;
}

} // namespace

int main() {
    // Stage 1: Process integrity & ABI trampoline verification
    const uint32_t integrity = RGIEVerifyProcessIntegrity(reinterpret_cast<void*>(&RGIECertifySingleAndDualGpu));
    assert((integrity & 2u) == 0);

    uint64_t bps_check = 0;
    const uint32_t abi_rc = RGIEAbiInvokeVerified4(
        reinterpret_cast<void*>(&RGIEComputeSplitBasisPoints),
        32ULL << 30, 16ULL << 30, 0, 0, &bps_check);
    assert(abi_rc == 0 && bps_check == 6666);

    // Stage 2: Scanout-coupled scheduler & zero-storage HID/RDTSC/QPC initialization
    const uint32_t hz = RGIESchedulerInit(750);
    assert(hz >= 24);
    const uint64_t seed0 = RGIEHidSeedInit();
    const uint32_t ctrl = RGIEHidPollInteractiveControl();
    assert((ctrl & CTRL_FLAG_ABORT_REQUESTED) == 0);

    // Prepare deterministic 256 KiB test tensor file on disk
    const wchar_t* wpath = L"build\\rgie_fullstack_tensor.bin";
    {
        std::ofstream ofs("build\\rgie_fullstack_tensor.bin", std::ios::binary | std::ios::trunc);
        assert(ofs.is_open());
        std::vector<float> payload(65536);
        for (size_t i = 0; i < payload.size(); ++i) {
            payload[i] = static_cast<float>((i % 32) + 1) * 0.0625f;
        }
        ofs.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size() * sizeof(float)));
    }

    ResidencyManager residency;
    ResidencyConfig rcfg{};
    rcfg.ram_budget_bytes = 64ULL * 1024ULL * 1024ULL;
    rcfg.worker_threads = 2;
    assert(residency.Initialize(rcfg) == ResidencyStatus::Ok);
    assert(residency.OpenBackingFile(wpath) == ResidencyStatus::Ok);

    // Stage 7: Live DXGI/Vulkan GPU certification + Deep2 Universal Host execution inside scanout frame
    RGIESchedulerBeginFrame();

    RGIE_GPU_CERT_REPORT gpu_report{};
    PipelineState pstate{};
    pstate.residency = &residency;
    pstate.gpu_report = &gpu_report;
    pstate.model_path = wpath;
    pstate.stages_passed = (1u << 0) | (1u << 1);

    DEEP2_EXEC_CONTEXT ctx{};
    ctx.ContextMagic = 0x58433244u; // 'D2CX'
    ctx.StructSize = sizeof(DEEP2_EXEC_CONTEXT);
    ctx.OutputBufferPtr = reinterpret_cast<uint64_t>(&pstate);
    ctx.GpuCertReportPtr = reinterpret_cast<uint64_t>(&gpu_report);
    ctx.StreamCallbackPtr = reinterpret_cast<uint64_t>(&Deep2IntegratedCallback);

    const uint32_t host_rc = RGIEUniversalDeep2HostExecute(&ctx);
    assert(host_rc == 0);
    pstate.stages_passed |= (1u << 6);

    // Stage 8: Scanout frame sync & clean scrub/shutdown
    (void)RGIESchedulerEndFrameSync(1);
    RGIE_SCHEDULER_METRICS smetrics{};
    RGIESchedulerGetMetrics(&smetrics);

    residency.Shutdown();
    RGIEHidSeedScrubAndShutdown();
    RGIESchedulerShutdown();
    pstate.stages_passed |= (1u << 7);

    assert(pstate.stages_passed == 0xFFu);

    std::printf(
        "PASS [8/8 STAGES]: GPUs=%u DualCert=%u SplitBps=%u PriVRAM=%lluMB SecVRAM=%lluMB Display=%ux%u@%uHz Dot=%.2f Seed=0x%016llX\n",
        gpu_report.HardwareGpuCount,
        gpu_report.DualGpuCertified,
        gpu_report.SplitBasisPoints,
        gpu_report.PrimaryVramBytes / (1024ULL * 1024ULL),
        gpu_report.SecondaryVramBytes / (1024ULL * 1024ULL),
        smetrics.DisplayWidth,
        smetrics.DisplayHeight,
        smetrics.RefreshHz,
        pstate.last_dot_product,
        seed0);
    return 0;
}