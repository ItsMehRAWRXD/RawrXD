#include "deep2/generic_vulkan_matmul.hpp"
#include "ggml-quants.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {
bool closeEnough(float a, float b) {
    const float d = std::fabs(a - b);
    return d <= 1.0e-4f * (1.0f + std::fabs(b));
}

uint16_t f32ToF16(float value) {
    uint32_t bits = 0;
    std::memcpy(&bits, &value, sizeof(bits));
    const uint32_t sign = (bits >> 16) & 0x8000u;
    int exp = static_cast<int>((bits >> 23) & 0xffu) - 127 + 15;
    uint32_t mant = bits & 0x7fffffu;
    if (exp <= 0) return static_cast<uint16_t>(sign);
    if (exp >= 31) return static_cast<uint16_t>(sign | 0x7c00u);
    mant += 0x1000u;
    return static_cast<uint16_t>(sign | (static_cast<uint32_t>(exp) << 10) |
                                 ((mant >> 13) & 0x3ffu));
}

float f16ToF32(uint16_t h) {
    const uint32_t sign = (h & 0x8000u) << 16;
    uint32_t exp = (h >> 10) & 0x1fu;
    uint32_t mant = h & 0x3ffu;
    uint32_t bits = 0;
    if (exp == 0) {
        if (mant == 0) bits = sign;
        else {
            exp = 127 - 15 + 1;
            while ((mant & 0x400u) == 0) { mant <<= 1; --exp; }
            bits = sign | (exp << 23) | ((mant & 0x3ffu) << 13);
        }
    } else if (exp == 31) bits = sign | 0x7f800000u | (mant << 13);
    else bits = sign | ((exp - 15 + 127) << 23) | (mant << 13);
    float out = 0.0f;
    std::memcpy(&out, &bits, sizeof(out));
    return out;
}

uint16_t f32ToBF16(float value) {
    uint32_t bits = 0;
    std::memcpy(&bits, &value, sizeof(bits));
    return static_cast<uint16_t>((bits + 0x8000u) >> 16);
}

float bf16ToF32(uint16_t h) {
    uint32_t bits = static_cast<uint32_t>(h) << 16;
    float out = 0.0f;
    std::memcpy(&out, &bits, sizeof(out));
    return out;
}

bool runCase(const char* name, int device, size_t rows, size_t cols,
             const std::vector<float>& weights,
             const std::vector<float>& input) {
    std::vector<float> expected(rows, 0.0f), actual(rows, 0.0f);
    for (size_t r = 0; r < rows; ++r)
        for (size_t c = 0; c < cols; ++c)
            expected[r] += weights[r * cols + c] * input[c];

    if (!RawrXD::Deep2::GenericVulkan::MatVec(
            device, GGML_TYPE_F32, weights.data(),
            weights.size() * sizeof(float), rows, cols,
            input.data(), actual.data())) {
        std::printf("%s=SKIP_OR_DISPATCH_FAIL\n", name);
        return false;
    }
    float maxError = 0.0f;
    for (size_t i = 0; i < rows; ++i)
        maxError = (std::max)(maxError, std::fabs(actual[i] - expected[i]));
    const bool pass = maxError <= 1.0e-4f;
    std::printf("%s=%s rows=%zu cols=%zu max_abs=%.9g\n",
                name, pass ? "PASS" : "FAIL", rows, cols, maxError);
    return pass;
}

bool runPackedCase(const char* name, int device, ggml_type type,
                   size_t rows, size_t cols,
                   const std::vector<uint16_t>& packed,
                   const std::vector<float>& input) {
    std::vector<float> expected(rows, 0.0f), actual(rows, 0.0f);
    for (size_t r = 0; r < rows; ++r)
        for (size_t c = 0; c < cols; ++c) {
            const uint16_t bits = packed[r * cols + c];
            const float w = type == GGML_TYPE_F16 ? f16ToF32(bits) : bf16ToF32(bits);
            expected[r] += w * input[c];
        }
    if (!RawrXD::Deep2::GenericVulkan::MatVec(
            device, type, packed.data(), packed.size() * sizeof(uint16_t),
            rows, cols, input.data(), actual.data())) {
        std::printf("%s=SKIP_OR_DISPATCH_FAIL\n", name);
        return false;
    }
    float maxError = 0.0f;
    for (size_t i = 0; i < rows; ++i)
        maxError = (std::max)(maxError, std::fabs(actual[i] - expected[i]));
    const bool pass = maxError <= 2.0e-3f;
    std::printf("%s=%s rows=%zu cols=%zu max_abs=%.9g\n",
                name, pass ? "PASS" : "FAIL", rows, cols, maxError);
    return pass;
}

using QuantizeRef = void (*)(const float*, void*, int64_t);
using DequantizeRef = void (*)(const void*, float*, int64_t);

bool runQuantCase(const char* name, int device, ggml_type type,
                  QuantizeRef quantize, DequantizeRef dequant,
                  size_t rows, size_t cols,
                  const std::vector<float>& input) {
    const size_t rowBytes = ggml_row_size(type, cols);
    std::vector<uint8_t> packed(rows * rowBytes);
    std::vector<float> expected(rows, 0.0f), actual(rows, 0.0f);
    std::vector<float> row(cols);
    for (size_t r = 0; r < rows; ++r) {
        for (size_t c = 0; c < cols; ++c)
            row[c] = static_cast<float>(static_cast<int>((r + c) % 19) - 9) * 0.03125f;
        quantize(row.data(), packed.data() + r * rowBytes, static_cast<int64_t>(cols));
        std::vector<float> decoded(cols);
        dequant(packed.data() + r * rowBytes, decoded.data(), static_cast<int64_t>(cols));
        for (size_t c = 0; c < cols; ++c) expected[r] += decoded[c] * input[c];
    }
    if (!RawrXD::Deep2::GenericVulkan::MatVec(
            device, type, packed.data(), packed.size(), rows, cols,
            input.data(), actual.data())) {
        std::printf("%s=SKIP_OR_DISPATCH_FAIL\n", name);
        return false;
    }
    float maxError = 0.0f;
    for (size_t i = 0; i < rows; ++i)
        maxError = (std::max)(maxError, std::fabs(actual[i] - expected[i]));
    // K-quant Vulkan paths quantize activations internally; use a bounded
    // envelope while still rejecting format/stride/addressing failures.
    const bool pass = maxError <= 0.25f * (1.0f + std::fabs(expected[0]));
    std::printf("%s=%s rows=%zu cols=%zu row_bytes=%zu max_abs=%.9g\n",
                name, pass ? "PASS" : "FAIL", rows, cols, rowBytes, maxError);
    return pass;
}
}

int main() {
    constexpr int device = 0;
    std::vector<float> identity(256 * 256, 0.0f);
    std::vector<float> x(256, 0.0f);
    for (size_t i = 0; i < 256; ++i) {
        identity[i * 256 + i] = 1.0f;
        x[i] = static_cast<float>(static_cast<int>(i % 17) - 8) * 0.125f;
    }

    std::vector<float> rectangular(3 * 256, 0.0f);
    for (size_t r = 0; r < 3; ++r)
        for (size_t c = 0; c < 256; ++c)
            rectangular[r * 256 + c] =
                static_cast<float>((r + 1) * (static_cast<int>(c % 11) - 5)) * 0.03125f;

    const bool a = runCase("VK01_F32_IDENTITY", device, 256, 256, identity, x);
    const bool b = runCase("VK02_F32_RECTANGULAR", device, 3, 256, rectangular, x);

    std::vector<uint16_t> packed(3 * 256);
    for (size_t i = 0; i < packed.size(); ++i)
        packed[i] = f32ToF16(static_cast<float>(static_cast<int>(i % 13) - 6) * 0.0625f);
    const bool f16 = runPackedCase("VK03_F16", device, GGML_TYPE_F16,
                                   3, 256, packed, x);
    for (size_t i = 0; i < packed.size(); ++i)
        packed[i] = f32ToBF16(static_cast<float>(static_cast<int>(i % 13) - 6) * 0.0625f);
    const bool bf16 = runPackedCase("VK04_BF16", device, GGML_TYPE_BF16,
                                    3, 256, packed, x);
    const bool q8 = runQuantCase("VK10_Q8_0", device, GGML_TYPE_Q8_0,
                                 reinterpret_cast<QuantizeRef>(quantize_row_q8_0_ref),
                                 reinterpret_cast<DequantizeRef>(dequantize_row_q8_0),
                                 3, 256, x);
    const bool q2 = runQuantCase("VK05_Q2_K", device, GGML_TYPE_Q2_K,
                                 reinterpret_cast<QuantizeRef>(quantize_row_q2_K_ref),
                                 reinterpret_cast<DequantizeRef>(dequantize_row_q2_K), 3, 256, x);
    const bool q3 = runQuantCase("VK06_Q3_K", device, GGML_TYPE_Q3_K,
                                 reinterpret_cast<QuantizeRef>(quantize_row_q3_K_ref),
                                 reinterpret_cast<DequantizeRef>(dequantize_row_q3_K), 3, 256, x);
    const bool q4 = runQuantCase("VK07_Q4_K", device, GGML_TYPE_Q4_K,
                                 reinterpret_cast<QuantizeRef>(quantize_row_q4_K_ref),
                                 reinterpret_cast<DequantizeRef>(dequantize_row_q4_K), 3, 256, x);
    const bool q5 = runQuantCase("VK08_Q5_K", device, GGML_TYPE_Q5_K,
                                 reinterpret_cast<QuantizeRef>(quantize_row_q5_K_ref),
                                 reinterpret_cast<DequantizeRef>(dequantize_row_q5_K), 3, 256, x);
    const bool q6 = runQuantCase("VK09_Q6_K", device, GGML_TYPE_Q6_K,
                                 reinterpret_cast<QuantizeRef>(quantize_row_q6_K_ref),
                                 reinterpret_cast<DequantizeRef>(dequantize_row_q6_K), 3, 256, x);

    std::vector<float> x512(512);
    for (size_t i = 0; i < x512.size(); ++i)
        x512[i] = static_cast<float>(static_cast<int>(i % 23) - 11) * 0.03125f;
    const bool multi = runQuantCase("VK11_Q4K_MULTIBLOCK", device, GGML_TYPE_Q4_K,
                                    reinterpret_cast<QuantizeRef>(quantize_row_q4_K_ref),
                                    reinterpret_cast<DequantizeRef>(dequantize_row_q4_K),
                                    5, 512, x512);

    const size_t offsetRowBytes = ggml_row_size(GGML_TYPE_Q4_K, 256);
    std::vector<uint8_t> offsetPacked(19 + offsetRowBytes * 3, 0xA5);
    std::vector<float> offsetRow(256);
    for (size_t c = 0; c < offsetRow.size(); ++c)
        offsetRow[c] = static_cast<float>(static_cast<int>(c % 7) - 3) * 0.0625f;
    for (size_t r = 0; r < 3; ++r)
        quantize_row_q4_K_ref(offsetRow.data(), reinterpret_cast<block_q4_K*>(offsetPacked.data() + 19 + r * offsetRowBytes), 256);
    std::vector<float> offsetExpected(3, 0.0f), offsetActual(3, 0.0f);
    std::vector<float> offsetX(256, 0.125f);
    std::vector<float> decodedOffset(256);
    for (size_t r = 0; r < 3; ++r) {
        dequantize_row_q4_K(reinterpret_cast<const block_q4_K*>(offsetPacked.data() + 19 + r * offsetRowBytes),
                            decodedOffset.data(), 256);
        for (size_t c = 0; c < 256; ++c) offsetExpected[r] += decodedOffset[c] * offsetX[c];
    }
    const bool offsetOk = RawrXD::Deep2::GenericVulkan::MatVec(
        device, GGML_TYPE_Q4_K, offsetPacked.data() + 19, offsetRowBytes * 3,
        3, 256, offsetX.data(), offsetActual.data());
    float offsetErr = 0.0f;
    for (size_t i = 0; i < 3; ++i)
        offsetErr = (std::max)(offsetErr, std::fabs(offsetActual[i] - offsetExpected[i]));
    const bool offsetPass = offsetOk && offsetErr <= 0.25f * (1.0f + std::fabs(offsetExpected[0]));
    std::printf("VK12_Q4K_NONZERO_OFFSET=%s max_abs=%.9g\n",
                offsetPass ? "PASS" : "FAIL", offsetErr);

    const bool q3Large = runQuantCase("VK14_Q3K_ATTENTION_2048", device, GGML_TYPE_Q3_K,
                                      reinterpret_cast<QuantizeRef>(quantize_row_q3_K_ref),
                                      reinterpret_cast<DequantizeRef>(dequantize_row_q3_K),
                                      2048, 2048,
                                      std::vector<float>(2048, 0.03125f));

    const size_t batchRows = 3, batchCols = 256;
    const size_t batchRowBytes = ggml_row_size(GGML_TYPE_Q6_K, batchCols);
    std::vector<uint8_t> batchWeights(batchRows * batchRowBytes);
    std::vector<float> batchInput(batchCols);
    for (size_t c = 0; c < batchCols; ++c)
        batchInput[c] = static_cast<float>(static_cast<int>(c % 13) - 6) * 0.03125f;
    for (size_t r = 0; r < batchRows; ++r)
        quantize_row_q6_K_ref(batchInput.data(), reinterpret_cast<block_q6_K*>(batchWeights.data() + r * batchRowBytes), 256);
    bool batchPass = true;
    for (size_t count : {size_t(1), size_t(2), size_t(4), size_t(8)}) {
        std::vector<RawrXD::Deep2::GenericVulkan::MatVecSlice> slices(count);
        std::vector<float> inputs(count * batchCols), outputs(count * batchRows);
        for (size_t i = 0; i < count; ++i) {
            slices[i].weights = batchWeights.data();
            slices[i].weight_bytes = batchWeights.size();
            std::copy(batchInput.begin(), batchInput.end(), inputs.begin() + i * batchCols);
        }
        const bool ok = RawrXD::Deep2::GenericVulkan::MatVecBatch(
            device, GGML_TYPE_Q6_K, slices.data(), count, batchRows, batchCols,
            inputs.data(), batchCols, outputs.data(), batchRows);
        batchPass = batchPass && ok;
        std::printf("VK15_Q6K_BATCH_%zu=%s\n", count, ok ? "PASS" : "FAIL");
    }

    std::vector<uint8_t> qa = offsetPacked, qb = offsetPacked;
    qb[19 + 8] ^= 0x5Au;
    std::vector<float> qaOut(3), qbOut(3), qaAgain(3);
    const bool qaOk = RawrXD::Deep2::GenericVulkan::MatVec(
        device, GGML_TYPE_Q4_K, qa.data() + 19, offsetRowBytes * 3,
        3, 256, offsetX.data(), qaOut.data());
    const bool qbOk = RawrXD::Deep2::GenericVulkan::MatVec(
        device, GGML_TYPE_Q4_K, qb.data() + 19, offsetRowBytes * 3,
        3, 256, offsetX.data(), qbOut.data());
    const bool qaAgainOk = RawrXD::Deep2::GenericVulkan::MatVec(
        device, GGML_TYPE_Q4_K, qa.data() + 19, offsetRowBytes * 3,
        3, 256, offsetX.data(), qaAgain.data());
    float repeatError = 0.0f;
    for (size_t i = 0; i < 3; ++i)
        repeatError = (std::max)(repeatError, std::fabs(qaOut[i] - qaAgain[i]));
    const bool quantCachePass = qaOk && qbOk && qaAgainOk &&
                                repeatError <= 1.0e-5f;
    std::printf("VK13_Q4K_RECYCLED_CONTENT=%s repeat_max_abs=%.9g\n",
                quantCachePass ? "PASS" : "FAIL", repeatError);

    // Exercise the production cache with distinct contents at one address
    // followed by the original contents. The API receives the same logical
    // dimensions and must not reuse stale encoded bytes.
    std::vector<float> altered = identity;
    altered[0] = 2.0f;
    std::vector<float> y1(256), y2(256);
    const bool c1 = RawrXD::Deep2::GenericVulkan::MatVec(
        device, GGML_TYPE_F32, altered.data(), altered.size() * sizeof(float),
        256, 256, x.data(), y1.data());
    const bool c2 = RawrXD::Deep2::GenericVulkan::MatVec(
        device, GGML_TYPE_F32, identity.data(), identity.size() * sizeof(float),
        256, 256, x.data(), y2.data());
    const bool c = c1 && c2 && closeEnough(y1[0], 2.0f * x[0]) &&
                   closeEnough(y2[0], x[0]);
    std::printf("VK13_F32_RECYCLED_CONTENT=%s\n", c ? "PASS" : "FAIL");
    const bool all = a && b && f16 && bf16 && q8 && q2 && q3 && q4 && q5 && q6 &&
                     multi && offsetPass && q3Large && batchPass && quantCachePass && c;
    std::printf("VK_FIXTURE_SUMMARY=%s\n", all ? "PASS" : "FAIL");
    return all ? 0 : 1;
}
