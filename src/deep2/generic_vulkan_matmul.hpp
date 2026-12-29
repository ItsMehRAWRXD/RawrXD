#pragma once

#include <cstddef>
#include <cstdint>

#include "ggml.h"

namespace RawrXD::Deep2::GenericVulkan {

struct MatVecSlice {
    const void* weights = nullptr;
    size_t weight_bytes = 0;
};

// Execute one quantized matrix-vector product through the canonical GGML
// Vulkan backend.  The weight layout is the ordinary GGUF row-major layout:
// [cols, rows], with one complete quantization row per output.  This adapter
// is deliberately narrow: it exists for quantization formats that Deep2's
// hand-written quant-dot shader does not cover yet (currently F32/IQ2_S/MXFP4/BF16).
// It never silently substitutes a CPU result; false means no GPU result was
// produced and the caller owns the explicit fallback decision.
bool MatVec(int32_t device,
            ggml_type type,
            const void* weights,
            size_t weight_bytes,
            size_t rows,
            size_t cols,
            const float* input,
            float* output);

// Execute independent quantized matrix-vector products as one backend graph.
// The slices may point at non-contiguous expert-bank windows. `input_stride`
// and `output_stride` are element strides; input_stride==0 repeats one input
// vector for every slice. This reduces host-visible submissions without
// changing the per-expert numerical contract.
bool MatVecBatch(int32_t device,
                 ggml_type type,
                 const MatVecSlice* slices,
                 size_t count,
                 size_t rows,
                 size_t cols,
                 const float* inputs,
                 size_t input_stride,
                 float* outputs,
                 size_t output_stride);

// Execute the canonical ggml SSM operators on the selected Vulkan device.
// These helpers operate on one decode step and keep all temporary tensors
// bounded to the active SSM state; they do not materialize model weights.
bool SSMConv(int32_t device, const float* state_and_input,
             const float* conv_weights, size_t d_conv,
             size_t d_conv_dim, float* output);

bool SSMScan(int32_t device, const float* state, const float* x,
             const float* dt, const float* a, const float* b,
             const float* c, size_t d_state, size_t head_dim,
             size_t n_heads, size_t n_groups, float* output,
             float* next_state);

}  // namespace RawrXD::Deep2::GenericVulkan
