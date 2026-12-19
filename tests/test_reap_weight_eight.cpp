#include "reap_weight_eight.hpp"
#include <cstdio>
#include <cstdint>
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
    void reap_weight_eight_compute(const uint8_t* weights, const float* activations, float* output, uint32_t scale_idx, const uint8_t* scales, const uint8_t* mins);
}

int main() {
    // Test data: 128 packed weights (64 bytes)
    uint8_t weights[64];
    float activations[128];
    float output[8];
    
    // Fill weights with pattern
    for (int i = 0; i < 64; i++) {
        weights[i] = static_cast<uint8_t>(i | ((i + 8) << 4));
    }
    
    // Fill activations with 1.0
    for (int i = 0; i < 128; i++) {
        activations[i] = 1.0f;
    }
    
    // Scales and mins (all 1.0 for simplicity)
    uint8_t scales[32];
    uint8_t mins[32];
    for (int i = 0; i < 32; i++) {
        scales[i] = 1;
        mins[i] = 0;
    }
    
    float output[8] = {0};
    
    // Call the function
    reap_weight_eight_compute(
        weights, activations, output, 0, 
        reinterpret_cast<const uint8_t*>(scales), 
        reinterpret_cast<const uint8_t*>(mins)
    );
    
    // Verify output: each should be sum of 16 weights * 1.0 * scale - min
    // With our test data, each weight nibble pair produces some value
    bool pass = true;
    for (int i = 0; i < 8; i++) {
        if (output[i] <= 0) {
            printf("FAIL: output[%d] = %f, expected > 0\n", i, output[i]);
            return 1;
        }
    }
    
    printf("PASS: reap_weight_eight_compute\n");
    return 0;
}