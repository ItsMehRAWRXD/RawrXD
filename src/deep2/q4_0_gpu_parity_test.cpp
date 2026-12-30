// ============================================================================
// q4_0_gpu_parity_test.cpp - Standalone Q4_0 GPU Parity Test
// Compares Deep2::VulkanCompute::DispatchGemvQuant(GGML_TYPE_Q4_0) with a CPU
// GEMV that follows the GGML Q4_0 layout (ggml-quants.c dequantize_row_q4_0).
// ============================================================================
#include "vulkan_compute.h"
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <random>
#include <vector>

namespace {

constexpr int kQ4_0 = 2;
constexpr uint32_t kBlockElems = 32;

struct BlockQ4_0 {
    uint16_t d;      // FP16 scale
    uint8_t qs[16];  // low nibbles are elements 0..15, high nibbles 16..31
};
static_assert(sizeof(BlockQ4_0) == 18, "Q4_0 block must be 18 bytes");

float halfToFloat(uint16_t h) {
    const int exponent = (h >> 10) & 0x1F;
    const int mantissa = h & 0x3FF;
    const float mag = exponent == 0 ? std::ldexp(static_cast<float>(mantissa), -24)
                                    : std::ldexp(static_cast<float>(mantissa | 0x400), exponent - 25);
    return (h & 0x8000) ? -mag : mag;
}

void dequantize(const BlockQ4_0& b, float* out) {
    const float d = halfToFloat(b.d);
    for (int j = 0; j < 16; ++j) {
        out[j] = static_cast<float>((b.qs[j] & 0x0F) - 8) * d;
        out[j + 16] = static_cast<float>((b.qs[j] >> 4) - 8) * d;
    }
}

constexpr float kMaxAbsError = 1e-2f;
constexpr float kMaxRelError = 1e-3f;

// Release builds define NDEBUG, so checks must not depend on assert().
void require(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "Q4_0_PARITY CHECK_FAILED %s\n", what);
        std::fflush(stderr);
        std::_Exit(2);
    }
}

// Owns one host mapping of a DeviceBuf for the lifetime of this object.
class MappedFloats {
public:
    MappedFloats(VkDevice device, const Deep2::VulkanCompute::DeviceBuf& buf, size_t count)
        : device_(device), memory_(buf.memory), count_(count) {
        require(device_ != VK_NULL_HANDLE && static_cast<bool>(buf), "mapping target is live");
        require(count_ > 0 && count_ <= std::numeric_limits<size_t>::max() / sizeof(float), "mapping count");
        const VkMemoryPropertyFlags need = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
        require((buf.memoryFlags & need) == need, "buffer is host visible and coherent");
        require(bytes() <= buf.size, "mapping fits in buffer");
        void* p = nullptr;
        require(vkMapMemory(device_, memory_, 0, bytes(), 0, &p) == VK_SUCCESS && p != nullptr, "vkMapMemory");
        data_ = static_cast<float*>(p);
    }
    ~MappedFloats() { vkUnmapMemory(device_, memory_); }
    MappedFloats(const MappedFloats&) = delete;
    MappedFloats& operator=(const MappedFloats&) = delete;

    size_t bytes() const { return count_ * sizeof(float); }
    float& operator[](size_t i) {
        require(data_ != nullptr && i < count_, "mapped index in range");
        return data_[i];
    }
    void write(const std::vector<float>& src) {
        require(src.size() == count_, "copy source size equals mapping size");
        std::memcpy(data_, src.data(), src.size() * sizeof(float));
    }

private:
    VkDevice device_;
    VkDeviceMemory memory_;
    size_t count_;
    float* data_ = nullptr;
};

std::vector<float> referenceGemv(const std::vector<BlockQ4_0>& w, const std::vector<float>& x,
                                 uint32_t rows, uint32_t cols) {
    require(cols % kBlockElems == 0 && x.size() == cols, "reference input geometry");
    const size_t perRow = cols / kBlockElems;
    require(w.size() == perRow * rows, "reference weight geometry");
    std::vector<float> deq(cols), y(rows);
    for (uint32_t r = 0; r < rows; ++r) {
        for (size_t b = 0; b < perRow; ++b) dequantize(w[r * perRow + b], deq.data() + b * kBlockElems);
        double sum = 0.0;
        for (uint32_t c = 0; c < cols; ++c) sum += static_cast<double>(deq[c]) * x[c];
        y[r] = static_cast<float>(sum);
    }
    return y;
}

}  // namespace

int main() {
    const std::vector<uint32_t> testCols = {32, 64, 96, 2048};
    const std::vector<uint32_t> testRows = {1, 4};
    const uint32_t maxCols = *std::max_element(testCols.begin(), testCols.end());
    const uint32_t maxRows = *std::max_element(testRows.begin(), testRows.end());

    Deep2::VulkanCompute vc(0);
    require(vc.initialize(), "VulkanCompute initialize");
    require(vc.computeReady(), "VulkanCompute compute ready");
    std::printf("Q4_0_PARITY GPU=%s TYPE=%d\n", vc.physicalInfo().name.c_str(), kQ4_0);

    Deep2::VulkanCompute::DeviceBuf in{}, out{};
    const VkBufferUsageFlags usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT |
                                     VK_BUFFER_USAGE_TRANSFER_SRC_BIT;
    const VkMemoryPropertyFlags host = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    require(vc.createBufferPublic(maxCols * sizeof(float), usage, host, in), "allocate input buffer");
    require(vc.createBufferPublic(maxRows * sizeof(float), usage, host, out), "allocate output buffer");

    std::mt19937 rng(42);
    // FP16 bit patterns from 2^-6 (0x2400) up to just below 0.5 (0x3800).
    std::uniform_int_distribution<int> scaleDist(0x2400, 0x37FF);
    std::uniform_real_distribution<float> actDist(-1.0f, 1.0f);
    std::uniform_int_distribution<int> byteDist(0, 255);

    uint64_t caseId = 0;
    int failures = 0;
    float worstAbs = 0.0f, worstRel = 0.0f;
    for (uint32_t cols : testCols) {
        for (uint32_t rows : testRows) {
            ++caseId;
            require(cols % kBlockElems == 0, "cols is a whole number of blocks");
            std::vector<BlockQ4_0> weights(static_cast<size_t>(rows) * (cols / kBlockElems));
            for (BlockQ4_0& b : weights) {
                b.d = static_cast<uint16_t>(scaleDist(rng));
                require(halfToFloat(b.d) > 0.0f, "nonzero FP16 scale");
                for (uint8_t& q : b.qs) q = static_cast<uint8_t>(byteDist(rng));
            }
            std::vector<float> x(cols);
            for (float& v : x) v = actDist(rng);
            const std::vector<float> ref = referenceGemv(weights, x, rows, cols);

            const size_t weightBytes = weights.size() * sizeof(BlockQ4_0);
            require(weightBytes == static_cast<size_t>(rows) * (cols / kBlockElems) * 18, "weight byte count");
            require(in.size >= cols * sizeof(float), "input buffer capacity");
            require(out.size >= rows * sizeof(float), "output buffer capacity");

            {
                MappedFloats mapped(vc.DeviceHandle(), in, cols);
                mapped.write(x);
            }
            {
                // Poison the output so a dispatch that writes nothing cannot pass.
                MappedFloats mapped(vc.DeviceHandle(), out, rows);
                for (uint32_t r = 0; r < rows; ++r) mapped[r] = std::numeric_limits<float>::quiet_NaN();
            }

            // A distinct cache key per case keeps recycled host addresses from aliasing.
            require(vc.DispatchGemvQuant(kQ4_0, weights.data(), weightBytes, in, out, rows, cols, caseId),
                    "DispatchGemvQuant");
            require(vkDeviceWaitIdle(vc.DeviceHandle()) == VK_SUCCESS, "vkDeviceWaitIdle");

            float maxAbs = 0.0f, maxRel = 0.0f;
            bool finite = true;
            {
                MappedFloats mapped(vc.DeviceHandle(), out, rows);
                require(ref.size() == rows, "reference output size");
                for (uint32_t r = 0; r < rows; ++r) {
                    const float gpu = mapped[r];
                    if (!std::isfinite(gpu) || !std::isfinite(ref[r])) {
                        finite = false;
                        continue;
                    }
                    const float a = std::fabs(gpu - ref[r]);
                    maxAbs = std::max(maxAbs, a);
                    maxRel = std::max(maxRel, a / std::max(1.0f, std::fabs(ref[r])));
                }
            }
            const bool pass = finite && maxAbs <= kMaxAbsError && maxRel <= kMaxRelError;
            if (!pass) ++failures;
            worstAbs = std::max(worstAbs, maxAbs);
            worstRel = std::max(worstRel, maxRel);
            std::printf("Q4_0_PARITY cols=%u rows=%u finite=%d max_abs=%g max_rel=%g result=%s\n",
                        cols, rows, finite ? 1 : 0, maxAbs, maxRel, pass ? "PASS" : "FAIL");
        }
    }

    vc.ReleaseDeviceBuffer(in);
    vc.ReleaseDeviceBuffer(out);
    require(!in && !out, "buffers released");
    vc.cleanup();
    std::printf("Q4_0_PARITY=%s cases=%llu failures=%d max_abs=%g max_rel=%g\n", failures ? "FAIL" : "PASS",
                static_cast<unsigned long long>(caseId), failures, worstAbs, worstRel);
    return failures ? 1 : 0;
}
