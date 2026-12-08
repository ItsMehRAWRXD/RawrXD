// ============================================================================
// K2TokenEmbedding.hpp — Real Token Embedding Lookup (K2-009)
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

#include "K2GlobalTensorIndex.hpp"

namespace Deep2 {

class K2TokenEmbedding {
public:
    struct Config {
        std::size_t hiddenSize = 7168;
        std::size_t vocabSize = 163840;
        std::size_t maxResidentBytes = 256ULL * 1024ULL * 1024ULL;
    };

    struct Result {
        bool ok = false;
        std::uint32_t tokenId = 0;
        std::size_t dimensions = 0;
        std::size_t bytesRead = 0;
        std::size_t peakResidency = 0;
        std::size_t finalResidency = 0;
        std::uint64_t checksum = 0;
        std::string error;
    };

    // GCC rejects a nested-class default argument with member initializers
    // inside the enclosing class; delegate from an inline default ctor.
    K2TokenEmbedding() : K2TokenEmbedding(Config{}) {}
    explicit K2TokenEmbedding(const Config& config);

    bool initialize(const GlobalTensorIndex* index);
    Result lookup(std::uint32_t tokenId, float* output);

    std::size_t hiddenSize() const noexcept { return config_.hiddenSize; }
    std::size_t vocabSize() const noexcept { return config_.vocabSize; }
    const std::string& tensorName() const noexcept { return tensorName_; }

private:
    Config config_;
    const GlobalTensorIndex* index_ = nullptr;
    GlobalTensorRef embedRef_{};
    bool hasEmbedRef_ = false;
    std::string tensorName_;

    std::size_t currentResidency_ = 0;
    std::size_t peakResidency_ = 0;

    bool locateEmbeddingTensor();
    bool decodeRow(const std::uint8_t* data, std::size_t bytes,
                   std::uint32_t ggmlType, float* output, std::size_t elements);

    static std::uint64_t checksum(const float* data, std::size_t count);
    void acquire(std::size_t bytes);
    void release(std::size_t bytes);
};

} // namespace Deep2
