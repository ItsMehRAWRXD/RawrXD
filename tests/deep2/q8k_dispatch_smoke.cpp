#include "deep2/vulkan_compute.h"
#include "q8k_reference_oracle.h"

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
    std::vector<float> output(18, -12345.0f);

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

    rawrxd::test::q8k::Q8KBlock x8 = rawrxd::test::q8k::quantize_row_q8_k(input.data(), (int)input.size());
    const double expect = rawrxd::test::q8k::vec_dot_q4_K_q8_K(w.data(), w.size(), x8, 256);

    int failures = 0;
    for (int i = 0; i < 1000; ++i) {
        if (!gpu.DispatchGemvQ8KDump(w.data(), w.size(), in, out, 1, 256) ||
            !gpu.DownloadVector(out, output.data(), output.size()) ||
            output[4] != output[4]) ++failures;
    }
    const double diff = std::fabs(output[17] - double(expect));
    std::printf("DUMP:"); for (int d=0; d<18; ++d) std::printf(" y[%d]=%g", d, output[d]); std::printf(" ref=%g\n", expect);

    auto runGpu = [&](const std::vector<unsigned char>& bw) {
        std::vector<float> o(18, -1.0f);
        if (!gpu.DispatchGemvQ8KDump(bw.data(), bw.size(), in, out, 1, 256)) return 0.0;
        if (!gpu.DownloadVector(out, o.data(), o.size())) return 0.0;
        return static_cast<double>(o[17]);
    };
    // Keep every payload alive until the Vulkan cache is destroyed.  The
    // compatibility cache key uses the caller pointer when no stable tensor
    // identity is supplied; allowing allocator address reuse here would make
    // this diagnostic compare a new payload against stale device weights.
    std::vector<std::vector<unsigned char>> retainedWeights;
    retainedWeights.reserve(16);
    for (int g = 0; g < 8; ++g) {
        std::vector<unsigned char> zw = w;
        for (int i = 4; i < 8; ++i) zw[i] &= 0xC0;
        for (int i = 8; i < 12; ++i) zw[i] &= 0x0F;
        std::vector<unsigned char> aw = zw;
        if (g < 4) {
            aw[4 + g] = (aw[4 + g] & 0xC0) | 0x01;
        } else {
            // Q4_K high groups use q[g+4].high_nibble for min low bits
            // and q[g].bits[7:6] for the minimum high bits.
            const int h = g - 4;
            aw[12 + h] = (aw[12 + h] & 0x0F) | 0x10;
            aw[8 + h] = (aw[8 + h] & 0x3F) | 0x40;
        }
        const double oz = rawrxd::test::q8k::vec_dot_q4_K_q8_K(zw.data(), zw.size(), x8, 256);
        const double oa = rawrxd::test::q8k::vec_dot_q4_K_q8_K(aw.data(), aw.size(), x8, 256);
        const double gz = runGpu(zw), ga = runGpu(aw);
        retainedWeights.push_back(std::move(zw));
        retainedWeights.push_back(std::move(aw));
        const double oc = oz - oa, gc = gz - ga;
        const double ratio = oc != 0.0 ? gc / oc : 0.0;
        std::printf("MIN-%02d oracle_corr=%.9g gpu_corr=%.9g ratio=%.9g error=%.9g\n",
                    g, oc, gc, ratio, std::fabs(gc - oc));
    }
    return (failures == 0 && diff < 1e-3) ? 0 : 1;
}
