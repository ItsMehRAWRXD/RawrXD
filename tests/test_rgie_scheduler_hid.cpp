#include <cassert>
#include <cstdint>
#include <cstdio>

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

extern "C" uint32_t RGIESchedulerInit(uint32_t budgetPermille);
extern "C" uint64_t RGIESchedulerBeginFrame();
extern "C" uint32_t RGIESchedulerHasFrameBudget();
extern "C" uint32_t RGIESchedulerEndFrameSync(uint32_t waitForScanout);
extern "C" void RGIESchedulerGetMetrics(RGIE_SCHEDULER_METRICS* pOutMetrics64);
extern "C" void RGIESchedulerShutdown();

extern "C" uint64_t RGIEHidSeedInit();
extern "C" uint64_t RGIEHidHarvestEntropy64();
extern "C" uint32_t RGIEHidPollInteractiveControl();
extern "C" void RGIEHidSeedScrubAndShutdown();

int main() {
    // 1. Initialize scheduler and probe live primary monitor
    const uint32_t hz = RGIESchedulerInit(750);
    assert(hz >= 24);

    RGIE_SCHEDULER_METRICS m{};
    RGIESchedulerGetMetrics(&m);
    assert(m.DisplayWidth > 0 && m.DisplayHeight > 0);
    assert(m.QpcFrequency > 0);
    assert(m.ComputeBudgetTicks < m.FramePeriodTicks);

    // 2. Run 3 scanout-paced frames
    for (int f = 0; f < 3; ++f) {
        const uint64_t t0 = RGIESchedulerBeginFrame();
        assert(t0 > 0);
        assert(RGIESchedulerHasFrameBudget() == 1);
        (void)RGIESchedulerEndFrameSync(1);
    }
    RGIESchedulerGetMetrics(&m);
    assert(m.CompletedFrames == 3);

    // 3. Verify zero-storage HID/QPC/RDTSC entropy uniqueness & non-blocking control poll
    const uint64_t e0 = RGIEHidSeedInit();
    const uint64_t e1 = RGIEHidHarvestEntropy64();
    const uint64_t e2 = RGIEHidHarvestEntropy64();
    assert(e0 != e1 && e1 != e2);

    const uint32_t ctrl = RGIEHidPollInteractiveControl();
    RGIEHidSeedScrubAndShutdown();
    RGIESchedulerShutdown();

    std::printf(
        "PASS: Display=%ux%u@%uHz DWM=%u Frames=%llu Overruns=%llu Entropy0=0x%016llX CtrlMask=0x%X\n",
        m.DisplayWidth, m.DisplayHeight, m.RefreshHz, m.DwmActive,
        m.CompletedFrames, m.BudgetOverruns, e0, ctrl);
    return 0;
}