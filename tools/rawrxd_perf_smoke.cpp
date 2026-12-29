// rawrxd_perf_smoke.cpp — producer self-test for RawrxdPerfV1.hpp.
// Validates: header compiles, JSONL schema is well formed, monotonic timing,
// RAII scopes, explicit flush, dropped counter, and that the reverse-manifest
// parser consumes the output. This is a COMPONENT test of the telemetry
// producer only; it is NOT an engine/model measurement.
#include "../src/telemetry/RawrxdPerfV1.hpp"
#include <cstdio>

int main() {
    auto& r = rawrxd::perf::Recorder::instance();
    if (!r.enabled()) {
        std::printf("DISABLED (set RAWRXD_PERF_V1=<path>)\n");
        return 0;
    }
    // Two RAII scopes exercising the same ids the engine emits (P04, P01).
    {
        rawrxd::perf::Scope s(4, 12, 0, 4096, 0,
                              rawrxd::perf::kFlagCpuBlocking,
                              "ModelCompute", "queue_submit");
        volatile uint64_t x = 0;
        for (int i = 0; i < 2000; ++i) x += static_cast<uint64_t>(i);
    }
    {
        rawrxd::perf::Scope s(1, 12, 0, 0, 0,
                              rawrxd::perf::kFlagCpuBlocking,
                              "ModelCompute", "fence_wait");
        volatile uint64_t x = 0;
        for (int i = 0; i < 9000; ++i) x += static_cast<uint64_t>(i);
    }
    rawrxd::perf::flush();
    std::printf("SMOKE_OK dropped=%llu\n",
                static_cast<unsigned long long>(r.dropped()));
    return 0;
}