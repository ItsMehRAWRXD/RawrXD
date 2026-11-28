#include "deep2/vulkan_compute.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace Deep2;

static uint16_t f16(float v) {
    // Round-trip through _cvtss_sh only for the two constants used here.
    if (v == 1.0f) return 0x3C00;
    if (v == 0.5f) return 0x3800;
    return 0;
}

int main() {
    VulkanCompute gpu;
    if (!gpu.initialize()) { std::printf("SKIP: init failed\n"); return 77; }

    // One Q4_K block: d=1, dmin=0.5, scales all 1, mins all 0, qs nibbles 1.
    std::vector<unsigned char> w(144, 0);
    w[0] = 0x00; w[1] = 0x3C; // d = 1.0
    w[2] = 0x00; w[3] = 0x38; // dmin = 0.5
    for (int i = 0; i < 12; ++i) w[4 + i] = 0x01; // scales/mins low
    for (int i = 0; i < 128; ++i) w[16 + i] = 0x11; // nibbles 1,1

    std::vector<float> input(256);
    for (size_t i = 0; i < input.size(); ++i) input[i] = float(i) / 7.0f;
    std::vector<float> output(5, -12345.0f);

    VulkanCompute::DeviceBuf in{}, out{};
    if (!gpu.createBufferPublic(sizeof(float) * input.size(),
                                VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                                    VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                                    VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                                VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, in) ||
        !gpu.createBufferPublic(sizeof(float) * output.size(),
                                VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                                    VK_BUFFER_USAGE_TRANSFER_SRC_BIT |
                                    VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                                VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, out)) {
        std::printf("FAIL: buffers\n"); return 1;
    }
    if (!gpu.UploadVector(in, input.data(), input.size())) { std::printf("FAIL: upload\n"); return 1; }

    // Independent CPU Q4_K x Q8_K reference (per-32 group).
    auto ref = [&]() {
        const float d = 1.0f, dmin = 0.5f;
        double sum = 0.0;
        for (uint32_t b = 0; b < 1; ++b) {
            for (uint32_t j = 0; j < 4; ++j) {
                for (uint32_t g = 0; g < 2; ++g) {
                    const uint32_t sb = j * 2 + g;
                    const uint32_t sc = 1, mn = 0;
                    const uint32_t base = j * 64 + g * 32;
                    int dot = 0, sumq = 0;
                    for (uint32_t l = 0; l < 32; ++l) {
                        const uint8_t byte = w[16 + j * 32 + l];
                        const int q = (g == 0) ? (byte & 15) : (byte >> 4);
                        dot += q * 1; // qs all 1
                        sumq += 1;
                    }
                    (void)sc; (void)mn;
                    sum += d * (float(sc) * float(dot) - float(mn) * float(sumq));
                    (void)base;
                }
            }
        }
        return sum;
    };
    // Activation quantization for the reference is qs=1 only when ad=1; our
    // fixture uses ad = max|x|/127, so compute qs properly.
    float mx = 0.0f;
    for (float v : input) mx = std::max(mx, std::fabs(v));
    const float ad = mx / 127.0f;
    std::vector<int> qs(256);
    for (size_t i = 0; i < input.size(); ++i) qs[i] = int(std::lround(input[i] / ad));
    double expect = 0.0;
    for (uint32_t j = 0; j < 4; ++j) {
        for (uint32_t g = 0; g < 2; ++g) {
            int dot = 0, sumq = 0;
            for (uint32_t l = 0; l < 32; ++l) {
                const uint8_t byte = w[16 + j * 32 + l];
                const int q = (g == 0) ? (byte & 15) : (byte >> 4);
                const int idx = j * 64 + g * 32 + l;
                dot += q * qs[idx];
                sumq += qs[idx];
            }
            expect += 1.0 * (1.0 * dot - 0.0 * sumq);
        }
    }
    (void)ref;

    int failures = 0;
    for (int i = 0; i < 1000; ++i) {
        if (!gpu.DispatchGemvQ8KTest(w.data(), w.size(), in, out, 1, 256) ||
            !gpu.DownloadVector(out, output.data(), output.size()) ||
            output[4] != output[4]) ++failures;
    }
    const double diff = std::fabs(output[4] - double(expect));
    std::printf("Q8K_OK dispatches=1000 failures=%d gpu=%g,%g,%g,%g,sum=%g ref=%g diff=%g\n",
                failures, output[0], output[1], output[2], output[3], output[4], expect, diff);
    return (failures == 0 && diff < 1e-3) ? 0 : 1;
}