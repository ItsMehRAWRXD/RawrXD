#include "reap_weight_scale_min.hpp"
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
    int reap_weight_scale_min_extract(const uint8_t* block, uint8_t* scales, uint8_t* mins);
}

int main() {
    // Create a test Q4_K block with known scales and mins
    uint8_t q4k_block[144] = {0};
    uint8_t scales[32];
    uint8_t mins[32];
    
    // Fill scales (0-31) and mins (32-63)
    for (int i = 0; i < 32; i++) {
        q4k_block[i] = static_cast<uint8_t>(i + 1);         // scales 1-32
        q4k_block[32 + i] = static_cast<uint8_t>(32 - i);   // mins 32-1
    }
    
    // Fill weights area with dummy data
    for (int i = 0; i < 64; i++) {
        q4k_block[64 + i] = static_cast<uint8_t>(i & 0xFF);
    }
    
    uint8_t scales[32];
    uint8_t mins[32];
    
    int result = reap_weight_scale_min_extract(q4k_block, scales, mins);
    
    if (!result) {
        printf("FAIL: Scale/min extraction returned 0\n");
        return 1;
    }
    
    // Verify scales
    for (int i = 0; i < 32; i++) {
        if (scales[i] != static_cast<uint8_t>(i + 1)) {
            printf("FAIL: Scale[%d] = %d, expected %d\n", i, scales[i], i + 1);
            return 1;
        }
    }
    
    // Verify mins
    for (int i = 0; i < 32; i++) {
        if (mins[i] != static_cast<uint8_t>(32 - i)) {
            printf("FAIL: Min[%d] = %d, expected %d\n", i, mins[i], 32 - i);
            return 1;
        }
    }
    
    printf("PASS: Scale/min extraction\n");
    return 0;
}