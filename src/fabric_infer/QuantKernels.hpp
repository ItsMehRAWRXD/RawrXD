#pragma once
// Independent decoders and matrix-vector kernels for the GGML tensor types
// present in the DeepSeek R1 and Kimi K2 Q4_K_M checkpoints.
#include <cstddef>
#include <cstdint>

namespace fabric_infer {

enum class DType : uint32_t { F32 = 0, F16 = 1, Q8_0 = 8, Q4_K = 12, Q5_K = 13, Q6_K = 14, BF16 = 30 };

struct BlockInfo {
    uint32_t elems;
    uint32_t bytes;
};

bool blockInfo(uint32_t type, BlockInfo& out);
const char* dtypeName(uint32_t type);
// Bytes of one contiguous row of n elements, or 0 if unsupported or misaligned.
size_t rowBytes(uint32_t type, size_t n);

// Decodes n contiguous elements.
void dequantize(uint32_t type, const uint8_t* src, float* dst, size_t n);
// Dot product of one packed row with x.
float dotRow(uint32_t type, const uint8_t* row, const float* x, size_t n);
// out[i] += s * decode(row)[i]
void axpyRow(uint32_t type, const uint8_t* row, float s, float* out, size_t n);

}  // namespace fabric_infer
