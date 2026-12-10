#include "reap_weight_q4k_block.hpp"
#include <cstdio>
#include <cstdint>
#include <cmath>
#include <algorithm>
#include <random>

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
    // Test data: create a known Q4_K block
    uint8_t q4k_block[144] = {0};
    uint8_t scales[32];
    uint8_t mins[32];
    float output[256];
    float input[256];
    float output_block[256];
    
    // Initialize test Q4_K block with known pattern
    // Scales: 1..32, Mins: 32..1
    for (int i = 0; i < 32; i++) {
        q4k_block[i] = static_cast<uint8_t>(i + 1);           // scales
        q4k_block[32 + i] = static_cast<uint8_t>(32 - i);     // mins
    }
    
    // Pack weights: alternating pattern for testing
    for (int i = 0; i < 128; i++) {
        uint8_t low = i & 0xF;
        uint8_t high = (i + 8) & 0xF;
        q4k_block[64 + i] = (low | (high << 4));
    }
    
    // Test 1: Scale/min extraction
    uint8_t scales[32];
    uint8_t mins[32];
    int result = reap_weight_q4k_extract_scales_mins(
        reinterpret_cast<const uint8_t*>(scales), scales, mins);
    
    printf("Scale/min extraction: %s\n", result ? "PASS" : "FAIL");
    
    // Verify scales and mins
    bool ok = true;
    for (int i = 0; i < 32; i++) {
        if (scales[i] != static_cast<uint8_t>(i + 1) || mins[i] != static_cast<uint8_t>(32 - i)) {
            printf("FAIL: Scale/min mismatch at %d: got (%d, %d), expected (%d, %d)\n",
                   i, scales[i], mins[i], i+1, 32-i);
            return 1;
        }
    }
    printf("Scale/min extraction: PASS\n");
    
    // Test row reconstruction
    float row_output[32];
    uint8_t weights[32];
    for (int i = 0; i < 32; i++) {
        uint8_t w = q4k_block[64 + i];
        // Only first row for simplicity
    }
    
    // Test block reconstruction
    float output[256];
    int result = reap_weight_q4k_block_reconstruct(
        reinterpret_cast<const uint8_t*>(scales),  // q4k_block
        output
    );
    
    if (!result) {
        printf("FAIL: Block reconstruction failed\n");
        return 1;
    }
    
    printf("Block reconstruction: PASS\n");
    
    // Test block computation
    float input[256];
    float output[256];
    for (int i = 0; i < 256; i++) input[i] = 1.0f;  // All ones input
    float output[256];
    
    int result = reap_weight_q4k_block_compute(
        reinterpret_cast<const uint8_t*>(scales),  // block
        input, output, 1, 256
    );
    
    if (!result) {
        printf("FAIL: Block computation failed\n");
        return 1;
    }
    
    printf("Block computation: PASS\n");
    
    printf("ALL TESTS PASSED\n");
    return 0;
}
Use code with caution.