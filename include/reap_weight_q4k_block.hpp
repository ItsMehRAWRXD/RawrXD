#pragma once

#include <cstdint>

namespace RawrXD::REAP {

// Q4_K block constants
constexpr uint32_t Q4K_BLOCK_SIZE = 256;
constexpr uint32_t Q4K_BLOCK_BYTES = 144;
constexpr uint32_t Q4K_SCALE_GROUPS = 8;
constexpr uint32_t Q4K_SCALES_PER_GROUP = 32;
constexpr uint32_t Q4K_MINIMUMS_PER_GROUP = 32;
constexpr uint32_t Q4K_WEIGHTS_PER_SCALE = 32;
constexpr uint32_t Q4K_SCALE_MIN_BYTES = 64;
constexpr uint32_t Q4K_WEIGHTS_OFFSET = 64;
constexpr uint32_t Q4K_WEIGHTS_BYTES = 64;

/// Extracts 32 scales and 32 minimums from a Q4_K block
/// @param block Pointer to 144-byte Q4_K block
/// @param scales Output buffer for 32 scales (1 byte each)
/// @param mins Output buffer for 32 minimums (1 byte each)
/// @return 1 on success, 0 on failure
int reap_weight_q4k_extract_scales_mins(
    const uint8_t* block,
    uint8_t* scales,
    uint8_t* mins
) noexcept;

/// Reconstructs a single row (32 weights) from Q4_K packed data
/// @param weights Pointer to 32 bytes of packed 4-bit weights (256 weights = 32 bytes)
/// @param scales Pointer to 32 scales (1 byte each)
/// @param mins Pointer to 32 minimums (1 byte each)
/// @param output Output buffer for 32 floats
/// @return 1 on success, 0 on failure
int reap_weight_q4k_reconstruct_row(
    const uint8_t* weights,
    const uint8_t* scales,
    const uint8_t* mins,
    float* output
) noexcept;

/// Reconstructs entire Q4_K block (256 weights) from packed data
/// @param block Pointer to 144-byte Q4_K block
/// @param output Output buffer for 256 floats
/// @return 1 on success, 0 on failure
int reap_weight_q4k_block_reconstruct(
    const uint8_t* block,
    float* output
) noexcept;

/// Full Q4_K block computation: dequantize, scale, and accumulate
/// @param block Pointer to 144-byte Q4_K block
/// @param input Input vector (cols floats)
/// @param output Output vector (rows floats)
/// @param rows Number of output rows
/// @param cols Number of input columns (input dimension)
/// @return 1 on success, 0 on failure
int reap_weight_q4k_block_compute(
    const uint8_t* block,
    const float* input,
    float* output,
    uint32_t rows,
    uint32_t cols
) noexcept;

} // namespace RawrXD::REAP