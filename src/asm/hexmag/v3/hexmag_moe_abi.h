// ============================================================================
// hexmag_moe_abi.h — HexMag MoE V3 ABI (shared between MASM and C/C++)
// ============================================================================
#pragma once

#include <cstdint>

#ifdef __cplusplus
extern "C" {
#endif

struct HXPick {
    uint32_t id;     // selected expert index
    float  weight;   // normalized softmax weight
};
static_assert(sizeof(HXPick) == 8, "HXPick must be 8 bytes");

struct HXMoEExpert {
    const float* gate_w;   // [input_dim x hidden_dim] row-major
    const float* up_w;     // [input_dim x hidden_dim] row-major
    const float* down_w;   // [hidden_dim x output_dim] row-major
};
static_assert(sizeof(HXMoEExpert) == 24, "HXMoEExpert must be 24 bytes");

struct HXMoEJob {
    const float*   scores;      // router scores, length n
    HXMoEExpert*   experts;     // array of n experts
    const float*   input;       // input vector, length input_dim
    float*         output;      // output vector, length output_dim (zeroed by caller)
    float*         scratch;     // workspace, length 2*hidden_dim + output_dim
    HXPick*        picks;       // top-k picks, length k
    uint32_t       n;           // expert count (<= 65536)
    uint32_t       k;           // top-k (<= n)
    uint32_t       input_dim;   // input dimension
    uint32_t       hidden_dim;  // gate/up output dimension
    uint32_t       output_dim;  // down output dimension
};
static_assert(sizeof(HXMoEJob) == 72, "HXMoEJob must be 72 bytes");

// int hx_moe_forward(const HXMoEJob *job)
// Returns 1 success, 0 invalid.
int hx_moe_forward(const HXMoEJob* job);

#ifdef __cplusplus
}
#endif
