#include "reap_weight_q4k_block.hpp"
#include <cstdio>
#include <cstdint>
#include <cmath>
#include <algorithm>

#define CHECK(cond, msg) \
    do { \
        if (!(cond)) { \
            std::printf("FAIL: %s\n", msg); \
            return 1; \
        } else { \
            std::printf("PASS: %s\n", msg); \
        } \
    } while(0)

extern "C" {
    int reap_weight_q4k_extract_scales_mins(const uint8_t* block, uint8_t* scales, uint8_t* mins);
    int reap_weight_q4k_reconstruct_row(const uint8_t* weights, const uint8_t* scales, const uint8_t* mins, float* output);
    int reap_weight_q4k_block_reconstruct(const uint8_t* block, float* output);
    int reap_weight_q4k_block_compute(const uint8_t* block, const float* input, float* output, uint32_t rows, uint32_t cols);
}

int main() {
    // Create test Q4_K block
    uint8_t q4k_block[144] = {0};
    uint8_t scales[32];
    uint8_t mins[32];
    float output[256];
    float input[256];
    float output_block[256];
    
    // Initialize test Q4_K block with known pattern
    // Scales: 1..32, Mins: 32..1
    for (int i = 0; i < 32; i++) {
        q4k_block[i] = static_cast<uint8_t>(i + 1);         // scales 1..32
        q4k_block[32 + i] = static_cast<uint8_t>(32 - i);   // mins 32..1
    }
    
    // Pack weights: simple pattern for testing
    for (int i = 0; i < 128; i++) {
        uint8_t low = i & 0xF;
        uint8_t high = (i + 8) & 0xF;
        q4k_block[64 + i] = (low | (high << 4));
    }
    
    // Test 1: Scale/min extraction
    uint8_t scales[32];
    uint8_t mins[32];
    int result = reap_weight_q4k_extract_scales_mins(q4k_block, scales, mins);
    if (!result) {
        printf("FAIL: Scale/min extraction failed\n");
        return 1;
    }
    
    // Verify extracted values
    for (int i = 0; i < 32; i++) {
        if (scales[i] != static_cast<uint8_t>(i + 1) || mins[i] != static_cast<uint8_t>(32 - i)) {
            printf("FAIL: Scale/min mismatch at %d\n", i);
            return 1;
        }
    }
    printf("PASS: Scale/min extraction\n");
    
    // Test row reconstruction
    float row_output[32];
    uint8_t weights[32];
    // Copy first 32 weights
    memcpy(weights, q4k_block + 64, 32);
    uint8_t scales_test[32];
    uint8_t mins_test[32];
    memcpy(scales_test, q4k_block, 32);
    memcpy(mins_test, q4k_block + 32, 32);
    
    int result = reap_weight_q4k_reconstruct_row(weights, scales_test, mins_test, output);
    if (!result) {
        printf("FAIL: Row reconstruction failed\n");
        return 1;
    }
    printf("PASS: Row reconstruction\n");
    
    // Test full block reconstruction
    float output_block[256];
    result = reap_weight_q4k_block_reconstruct(q4k_block, output);
    if (!result) {
        printf("FAIL: Block reconstruction failed\n");
        return 1;
    }
    printf("PASS: Block reconstruction\n");
    
    // Test block computation
    float input[256];
    float output_block[256];
    for (int i = 0; i < 256; i++) input[i] = 1.0f;
    
    int result = reap_weight_q4k_block_compute(
        q4k_block, input, output_block, 1, 256
    );
    
    if (!result) {
        printf("FAIL: Block computation failed\n");
        return 1;
    }
    
    printf("PASS: Block computation\n");
    printf("ALL TESTS PASSED\n");
    return 0;
}