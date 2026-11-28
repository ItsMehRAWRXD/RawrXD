#include "deep2/vulkan_compute.h"

#include <cstdio>
#include <cstring>
#include <vector>

using namespace Deep2;

int main() {
    VulkanCompute gpu;
    if (!gpu.initialize()) {
        std::printf("SKIP: VulkanCompute initialize failed\n");
        return 77;
    }

    // One Q4_K block: d=0, dmin=0, scales 0, qs 0 -> all weights zero.
    std::vector<unsigned char> weights(144, 0);
    std::vector<float> input(256, 1.0f);
    std::vector<float> output(1, -1.0f);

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
        std::printf("FAIL: buffer allocation\n");
        return 1;
    }
    if (!gpu.UploadVector(in, input.data(), input.size())) {
        std::printf("FAIL: upload\n");
        return 1;
    }
    int failures = 0;
    for (int i = 0; i < 1000; ++i) {
        if (!gpu.DispatchGemvQ8KTest(weights.data(), weights.size(), in, out, 1, 256) ||
            !gpu.DownloadVector(out, output.data(), output.size()) ||
            output[0] != output[0]) {
            ++failures;
        }
    }
    std::printf("Q8K_OK dispatches=1000 failures=%d\n", failures);
    return failures == 0 ? 0 : 1;
}