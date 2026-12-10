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
constexpr uint32_t Q4K_BLOCK_BYTES = 144;
constexpr uint32_t Q4K_SCALE_MIN_BYTES = 64;
constexpr uint32_t Q4K_WEIGHTS_OFFSET = 64;
constexpr uint32_t Q4K_SCALE_MIN_SIZE = 64;
constexpr uint32_t Q4K_SCALE_MIN_SIZE = 64;
constexpr uint32_t Q4K_WEIGHTS_OFFSET = 64;
constexpr uint32_t Q4K_SCALE_MIN_SIZE = 64;

/// Complete Q4_K block reconstruction with byte-exact precision
/// @param block Pointer to 144-byte Q4_K block
/// @param output Output buffer for 256 floats
/// @return 1 on success, 0 on failure
int reap_weight_q4k_complete_reconstruct(
    const uint8_t* block,
    float* output
) noexcept;

/// Validates a Q4_K block for structural correctness
/// @param block Pointer to 144-byte Q4_K block
/// @return 1 if valid, 0 on failure
int reap_weight_q4k_validate(
    const uint8_t* block
) noexcept;

} // namespace RawrXD::REAP