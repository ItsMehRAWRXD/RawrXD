#pragma once
#include "deterministic_decode.hpp"
#include "decode_workspace.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace deep2 {

// Tiny backend-neutral pipeline skeleton that shows exactly where Deep2
// should bind its optimized Vulkan/AVX bodies while retaining the contracts.
class DeterministicPipeline {
public:
    explicit DeterministicPipeline(IDeterministicBackend& backend)
        : backend_(backend) {}

    void project(
        const MatrixView& weights,
        const float* input,
        float* output,
        std::size_t output_count) {
        backend_.gemv(weights, input, {output, output_count});
    }

    void tensor_parallel_merge(
        const std::vector<const float*>& rank_outputs,
        std::size_t count,
        float* output) {
        backend_.reduce(rank_outputs, count, output);
    }

    Token select_token(const float* logits, std::size_t vocab) const noexcept {
        return argmax_stable(logits, vocab);
    }

private:
    IDeterministicBackend& backend_;
};

} // namespace deep2
