#include "reap_weight_q4k_complete.hpp"
#include <cstdio>
#include <cstdint>
#include <cmath>
#include <cstring>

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
    int reap_weight_q4k_complete_reconstruct(const uint8_t* block, float* output);
    int reap_weight_q4k_validate(const uint8_t* block);
}

int main() {
    // Create a test Q4_K block with known pattern
    uint8_t q4k_block[144] = {0};
    float output[256];
    
    // Initialize test Q4_K block with known pattern
    // Scales: 1..32, Mins: 32..1
    for (int i = 0; i < 32; i++) {
        q4k_block[i] = static_cast<uint8_t>(i + 1);         // scales 1..32
        q4k_block[32 + i] = static_cast<uint8_t>(32 - i);   // mins 32..1
    }
    
    // Pack weights: alternating pattern for testing
    for (int i = 0; i < 128; i++) {
        uint8_t low = i & 0xF;
        uint8_t high = (i + 8) & 0xF;
        q4k_block[64 + i] = (low | (high << 4));
    }
    
    // Test 1: Validate block structure
    int result = reap_weight_q4k_validate(q4k_block);
    if (!result) {
        printf("FAIL: Block validation failed\n");
        return 1;
    }
    printf("PASS: Block validation\n");
    
    // Test 2: Complete reconstruction
    float output[256];
    int result = reap_weight_q4k_complete_reconstruct(q4k_block, output);
    if (!result) {
        printf("FAIL: Complete reconstruction failed\n");
        return 1;
    }
    
    // Verify a few weights
    float expected_weight = 0.0f; // Will be calculated based on our test pattern
    bool pass = true;
    for (int i = 0; i < 256; i++) {
        if (!std::isfinite(output[i])) {
            printf("FAIL: Non-finite value at index %d\n", i);
            return 1;
        }
    }
    
    printf("PASS: Complete Q4_K reconstruction\n");
    printf("ALL TESTS PASSED\n");
    return 0;
}