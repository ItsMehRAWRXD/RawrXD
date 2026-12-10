#pragma once

#include "decoda/decoda.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace decoda {

// Runtime decision produced after one full-model/logit pass.
enum class RuntimeAction : std::uint8_t {
    Commit = 0,
    Refine = 1,
    ExactRequired = 2,
    Error = 3
};

struct RuntimePolicy {
    double requested_quality = 0.0;   // synthetic quality request, clamped to [0,1]
    bool require_certified = true;    // if true, statistical evidence can never commit
    std::string label;
};

struct RuntimeReceipt {
    std::uint64_t passes = 0;
    std::uint64_t refinements = 0;
    std::uint64_t certified_commits = 0;
    std::uint64_t exact_commits = 0;
    std::uint64_t statistical_observations = 0;
    std::uint32_t final_planes = 0;
    bool used_outliers = false;
    bool used_exact = false;
    double final_margin = 0.0;
    double final_epsilon = 0.0;
    Evidence final_evidence = Evidence::None;
};

// One decode-decision precision state machine. The engine should run the whole
// token forward at state(), then call observeCertifiedLogits() with a genuine
// end-to-end bound. If that bound is incomplete, this class fails closed by
// refining until the exact path is required.
class PrecisionSession {
public:
    void begin(std::uint32_t available_planes,
               bool outliers_available,
               bool exact_available,
               const RuntimePolicy& policy = {});

    const FidelityState& state() const noexcept { return state_; }
    const RuntimeReceipt& receipt() const noexcept { return receipt_; }
    bool committed() const noexcept { return committed_; }

    RuntimeAction observeCertifiedLogits(const float* logits,
                                          std::uint32_t count,
                                          double epsilon,
                                          bool bound_complete);

    RuntimeAction observeStatisticalLogits(const float* approximate_logits,
                                            const float* authoritative_logits,
                                            std::uint32_t count);

    // Call only after the exact-authority network path produced these logits.
    RuntimeAction observeExactLogits(const float* logits, std::uint32_t count);

private:
    RuntimeAction refineOrRequireExact();

    RuntimePolicy policy_{};
    FidelityState state_{};
    RuntimeReceipt receipt_{};
    DynamicProbe probe_{};
    std::uint32_t available_planes_ = 0;
    bool outliers_available_ = false;
    bool exact_available_ = false;
    bool committed_ = false;
};

class TensorBank {
public:
    bool add(const std::string& name, Tensor tensor);
    bool encode(const std::string& name,
                const float* source,
                std::uint32_t rows,
                std::uint32_t cols,
                const BuildOptions& options = {});
    bool load(const std::string& name,
              const std::string& path,
              std::string* error = nullptr);
    bool save(const std::string& name,
              const std::string& path,
              std::string* error = nullptr) const;

    // Multi-tensor model container. Each entry embeds the canonical Tensor v1
    // payload and the archive fingerprints names + bytes to detect corruption.
    bool saveArchive(const std::string& path, std::string* error = nullptr) const;
    bool loadArchive(const std::string& path, std::string* error = nullptr);
    std::vector<std::string> names() const;

    const Tensor* find(const std::string& name) const noexcept;
    Tensor* find(const std::string& name) noexcept;
    std::size_t size() const noexcept { return entries_.size(); }

private:
    struct Entry {
        std::string name;
        Tensor tensor;
    };
    std::vector<Entry> entries_;
};

using ExactMatvecFn = bool (*)(void* context,
                               const char* tensor_name,
                               const float* x,
                               float* y,
                               std::uint32_t rows,
                               std::uint32_t cols);

struct MatvecResult {
    bool ok = false;
    bool used_decoda = false;
    bool used_exact = false;
    bool bound_complete = false;
    double output_error_bound = 0.0;
};

// Deep2 LinearW bridge. Approximate states use the Decoda TensorBank. Exact
// states, or tensors not encoded in Decoda, delegate to the caller's existing
// authoritative matvec implementation instead of emulating it.
MatvecResult executeMatvec(const TensorBank& bank,
                           const FidelityState& state,
                           const std::string& tensor_name,
                           const float* x,
                           float* y,
                           std::uint32_t rows,
                           std::uint32_t cols,
                           ExactMatvecFn exact_fn,
                           void* exact_context);

} // namespace decoda
