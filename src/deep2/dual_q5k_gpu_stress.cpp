#include "vulkan_compute.h"
#include "ggml-quants.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <random>
#include <vector>

static bool runLane(Deep2::VulkanCompute& vc, const std::vector<block_q5_K>& w,
                    const std::vector<float>& x, const std::vector<float>& ref,
                    uint32_t rows) {
    constexpr uint32_t cols = 8192, blocks = cols / QK_K;
    const auto usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                       VK_BUFFER_USAGE_TRANSFER_DST_BIT |
                       VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
    Deep2::VulkanCompute::DeviceBuf in{}, out{};
    const auto cleanup = [&] {
        vc.ReleaseDeviceBuffer(in);
        vc.ReleaseDeviceBuffer(out);
    };
    if (!vc.createBufferPublic(cols * sizeof(float), usage,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, in) ||
        !vc.createBufferPublic(rows * sizeof(float), usage,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, out) ||
        !vc.UploadVector(in, x.data(), cols)) { cleanup(); return false; }
    std::vector<float> got(rows);
    if (!vc.DispatchGemvQuant(13, w.data(), w.size() * sizeof(w[0]), in, out, rows, cols, 0) ||
        !vc.DownloadVector(out, got.data(), rows)) { cleanup(); return false; }
    float maxAbs = 0.0f, maxRel = 0.0f;
    for (uint32_t i = 0; i < rows; ++i) {
        const float a = std::fabs(got[i] - ref[i]);
        maxAbs = std::max(maxAbs, a);
        maxRel = std::max(maxRel, a / std::max(1.0f, std::fabs(ref[i])));
    }
    std::printf("GPU=%s MAX_ABS=%g MAX_REL=%g DEVICE_LOST=%d\n",
                vc.physicalInfo().name.c_str(), maxAbs, maxRel,
                vc.DeviceIsLost() ? 1 : 0);
    const bool pass = maxAbs <= 1e-2f && maxRel <= 1e-3f && !vc.DeviceIsLost();
    cleanup();
    return pass;
}

int main() {
    constexpr uint32_t cols = 8192, rows = 1, blocks = cols / QK_K;
    std::mt19937 rng(0x51A5u);
    std::uniform_real_distribution<float> dist(-1.0f, 1.0f);
    std::vector<float> x(cols);
    for (float& v : x) v = dist(rng);
    std::vector<block_q5_K> w(blocks);
    quantize_row_q5_K_ref(x.data(), w.data(), cols);
    for (float& v : x) v = dist(rng);
    std::vector<float> ref(rows);
    std::vector<float> deq(QK_K);
    double sum = 0.0;
    for (uint32_t b = 0; b < blocks; ++b) {
        dequantize_row_q5_K(w.data() + b, deq.data(), QK_K);
        for (uint32_t j = 0; j < QK_K; ++j) sum += double(deq[j]) * x[b * QK_K + j];
    }
    ref[0] = static_cast<float>(sum);
    bool a = false, b = false;
    {
        Deep2::VulkanCompute r9700(0), rx7800(2);
        if (!r9700.initialize() || !rx7800.initialize()) return 2;
        a = runLane(r9700, w, x, ref, rows);
        b = runLane(rx7800, w, x, ref, rows);
    }
    std::printf("DUAL_Q5K_IN_PROCESS_PASS=%d SHARED_LEDGER_USED=%llu PEAK=%llu\n",
                (a && b) ? 1 : 0,
                (unsigned long long)Deep2::ReapMemoryBudget::instance().used(),
                (unsigned long long)Deep2::ReapMemoryBudget::instance().peak());
    for (const auto& bucket : Deep2::ReapMemoryBudget::instance().outstandingBuckets())
        std::printf("OUTSTANDING_CHARGE_BYTES=%llu COUNT=%llu\n",
                    (unsigned long long)bucket.bytes,
                    (unsigned long long)bucket.count);
    return (a && b && Deep2::ReapMemoryBudget::instance().used() == 0) ? 0 : 1;
}
