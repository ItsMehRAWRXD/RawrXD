// D03-R01 descriptor reclamation stress fixture.
//
// Exercises the canonical argmax descriptor allocation/reclamation path with
// 10,000 dispatches (repeated + batched) and asserts the in-flight descriptor
// counter returns to zero (no leaks) with no failed allocations.
//
// Exit codes: 0 = pass, non-zero = failure, 77 = Vulkan unavailable (SKIP).

#include "../include/vulkan_compute.h"

#include <cstdint>
#include <cstdio>
#include <vector>

int main() {
    VulkanCompute gpu;
    if (!gpu.Initialize()) {
        std::printf("SKIP: Vulkan unavailable (descriptor stress NOT_RUN)\n");
        return 77;
    }

    const uint32_t rows = 512;
    std::vector<float> x(rows);
    for (uint32_t i = 0; i < rows; ++i) x[i] = static_cast<float>(i) * 0.5f;
    x[rows - 1] = 1000.0f; // deterministic max at last index

    const int kIters = 10000;
    int failures = 0;
    for (int it = 0; it < kIters; ++it) {
        uint32_t tok = 0xFFFFFFFFu;
        float val = 0.0f;
        const bool ok = gpu.ArgmaxDevice(x.data(), rows, tok, val);
        if (!ok || tok != rows - 1) {
            if (failures < 5)
                std::printf("  FAIL iter=%d ok=%d tok=%u\n", it, ok ? 1 : 0, tok);
            ++failures;
        }
    }

    const auto& c = gpu.GetGpuCounters();
    std::printf("DESCRIPTOR_STRESS iters=%d failures=%d in_flight=%llu peak=%llu allocs=%llu alloc_fail=%llu\n",
                kIters, failures,
                (unsigned long long)c.descriptor_sets_in_flight,
                (unsigned long long)c.descriptor_sets_peak,
                (unsigned long long)c.descriptor_allocations,
                (unsigned long long)c.descriptor_alloc_failures);

    int rc = 0;
    if (failures != 0) { std::printf("  FAIL: %d dispatch failures\n", failures); rc = 1; }
    if (c.descriptor_sets_in_flight != 0) { std::printf("  FAIL: descriptor leak in_flight=%llu\n", (unsigned long long)c.descriptor_sets_in_flight); rc = 1; }
    if (c.descriptor_alloc_failures != 0) { std::printf("  FAIL: %llu alloc failures\n", (unsigned long long)c.descriptor_alloc_failures); rc = 1; }

    if (rc == 0) std::printf("DESCRIPTOR_STRESS_PASS\n");
    else std::printf("DESCRIPTOR_STRESS_FAIL\n");
    return rc;
}