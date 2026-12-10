#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace decoda {

enum class Evidence : std::uint8_t {
    None = 0,
    StatisticalProbe = 1,
    CertifiedBound = 2,
    ExactFallback = 3
};

struct BuildOptions {
    std::uint32_t block_size = 64;
    std::uint32_t residual_bits = 8;      // 1..16
    float outlier_sigma = 3.0f;           // <=0 disables sparse outliers
    bool store_exact_f32 = true;           // authoritative lazy escape tier
};

struct FidelityState {
    bool include_outliers = false;
    std::uint32_t residual_planes = 0;     // MSB-first residual planes
    bool exact = false;                    // use authoritative F32 tail directly
    std::string label;                     // synthetic/virtual quality label only
};

struct TensorStats {
    std::uint64_t elements = 0;
    std::uint64_t ternary_payload_bytes = 0; // packed trits only: 5 symbols/byte
    std::uint64_t ternary_scale_bytes = 0;   // per-block alpha table
    std::uint64_t ternary_bytes = 0;         // total base storage = payload + alpha
    std::uint64_t outlier_count = 0;
    std::uint64_t outlier_bytes = 0;         // CSR row ptr + col index + values
    std::uint64_t residual_sign_bytes = 0;
    std::uint64_t residual_scale_bytes = 0;
    std::uint64_t residual_payload_bytes = 0; // all stored MSB-first plane bitsets
    std::uint64_t residual_plane_bytes = 0;  // total residual archive storage
    std::uint64_t exact_tail_bytes = 0;
    std::uint64_t source_fnv1a64 = 0;        // byte fingerprint; not cryptographic proof
};

struct StorageStats {
    std::uint64_t elements = 0;
    std::uint64_t ternary_payload_bytes = 0;
    std::uint64_t ternary_scale_bytes = 0;
    std::uint64_t outlier_bytes = 0;
    std::uint64_t residual_sign_bytes = 0;
    std::uint64_t residual_scale_bytes = 0;
    std::uint64_t residual_plane_bytes = 0;
    std::uint64_t exact_tail_bytes = 0;
    std::uint64_t total_bytes = 0;
    double bits_per_weight = 0.0;
};

struct DecisionResult {
    std::uint32_t top1 = 0;
    std::uint32_t top2 = 0;
    float top1_logit = 0.0f;
    float top2_logit = 0.0f;
    float margin = 0.0f;
    float epsilon = 0.0f;
    Evidence evidence = Evidence::None;
    bool commit = false;
};

struct ProbeStats {
    std::uint64_t samples = 0;
    std::uint64_t top1_matches = 0;
    std::uint64_t top1_mismatches = 0;
    double empirical_match_rate = 0.0;
    double max_observed_logit_error = 0.0;
    // Wilson upper bound for mismatch probability at caller-supplied z.
    // This remains statistical evidence; it is never a certificate.
    double mismatch_upper_bound = 1.0;
};

class Tensor {
public:
    Tensor() = default;

    static Tensor encode(const float* source,
                         std::uint32_t rows,
                         std::uint32_t cols,
                         const BuildOptions& options = {});

    bool valid() const noexcept;
    std::uint32_t rows() const noexcept { return rows_; }
    std::uint32_t cols() const noexcept { return cols_; }
    std::uint32_t residualBits() const noexcept { return residual_bits_; }
    bool hasExactTail() const noexcept { return !exact_source_.empty(); }
    std::uint64_t sourceFingerprint() const noexcept { return source_fnv1a64_; }

    // Default synthetic-quality mapper. The label has no numerical meaning.
    // 0.00 => ternary only
    // 0.15 => + sparse outliers
    // 0.30..0.999 => progressively more residual planes
    // 1.00 => authoritative F32 exact tail when present
    FidelityState stateForQuality(double normalized_quality,
                                  const std::string& label = {}) const;

    // Finds the cheapest stored state whose worst row L1 weight error is <= limit.
    // This is a representation bound, not an end-to-end model certificate.
    FidelityState cheapestForMaxRowL1Error(double limit,
                                           const std::string& label = {}) const;

    // Detectable/fail-closed form. Returns false when no stored approximate
    // state satisfies limit and no exact authority is present.
    bool tryCheapestForMaxRowL1Error(double limit, FidelityState& out,
                                     const std::string& label = {}) const;

    // y = W_state * x. exact=true uses the canonical F32 source tail directly.
    void matvec(const float* x, float* y, const FidelityState& state) const;

    // Conservative one-layer error:
    // |(W_source-W_state)x|_inf <= max_row_L1_error * |x|_inf
    double outputInfErrorBound(const float* x, const FidelityState& state) const;
    double maxRowL1WeightError(const FidelityState& state) const;

    // Debug/verification accessor.
    float reconstructedWeight(std::uint32_t row,
                              std::uint32_t col,
                              const FidelityState& state) const;

    TensorStats stats() const noexcept;

    // Actual bytes physically needed by one fidelity state. By default an
    // unused exact F32 tail is treated as cold/paged data. Set
    // exact_tail_resident=true to include the stored exact shadow even while
    // executing an approximate state.
    StorageStats storageForState(const FidelityState& state,
                                 bool exact_tail_resident = false) const noexcept;

    // Canonical single-tensor binary payload. serialize()/deserialize() are the
    // in-memory authority used by both standalone .decoda tensors and model archives.
    std::vector<std::uint8_t> serialize(std::string* error = nullptr) const;
    static Tensor deserialize(const std::uint8_t* data,
                              std::size_t size,
                              std::string* error = nullptr);
    bool save(const std::string& path, std::string* error = nullptr) const;
    static Tensor load(const std::string& path, std::string* error = nullptr);

private:
    std::uint32_t rows_ = 0;
    std::uint32_t cols_ = 0;
    std::uint32_t block_size_ = 0;
    std::uint32_t residual_bits_ = 0;
    std::uint64_t source_fnv1a64_ = 0;

    // Base: alpha per flattened block + packed balanced ternary.
    std::vector<float> alpha_;
    std::vector<std::uint8_t> trits5_;

    // Sparse residual outliers in CSR, correction relative to ternary base.
    std::vector<std::uint32_t> outlier_row_ptr_;
    std::vector<std::uint32_t> outlier_col_;
    std::vector<float> outlier_value_;

    // Progressive residual: per-row scale, sign bitset, MSB-first magnitude planes.
    std::vector<float> residual_scale_;
    std::vector<std::uint8_t> residual_sign_;
    std::vector<std::uint8_t> residual_planes_;

    // Optional authoritative exact F32 tail. It is intentionally lazy data:
    // approximate execution never needs to touch it.
    std::vector<float> exact_source_;

    // Precomputed row L1 source-vs-state error.
    // base: rows
    // progressive: (residual_bits+1)*rows; p=0 means base+outliers.
    std::vector<double> row_error_base_;
    std::vector<double> row_error_progressive_;

    std::int8_t tritAt(std::uint64_t flat) const noexcept;
    bool signAt(std::uint64_t flat) const noexcept;
    std::uint32_t magnitudePrefix(std::uint64_t flat,
                                  std::uint32_t planes) const noexcept;
    float baseWeight(std::uint64_t flat) const noexcept;
    float sparseCorrection(std::uint32_t row, std::uint32_t col) const noexcept;
    float progressiveResidual(std::uint32_t row,
                              std::uint32_t col,
                              std::uint32_t planes) const noexcept;
};

class DecisionGate {
public:
    // A mathematical commit is allowed only for CertifiedBound or ExactFallback.
    // StatisticalProbe can report empirical confidence but can never commit as certified.
    static DecisionResult evaluate(const float* logits,
                                   std::uint32_t count,
                                   float epsilon,
                                   Evidence evidence);

    // Exact fallback has epsilon=0 by definition relative to the stored source authority.
    static DecisionResult exact(const float* logits, std::uint32_t count) {
        return evaluate(logits, count, 0.0f, Evidence::ExactFallback);
    }
};

class DynamicProbe {
public:
    void observe(const float* approximate_logits,
                 const float* authoritative_logits,
                 std::uint32_t count);

    ProbeStats stats(double z = 3.2905267314919255 /* ~99.9% two-sided */) const;

private:
    std::uint64_t samples_ = 0;
    std::uint64_t matches_ = 0;
    double max_error_ = 0.0;
};

// Safe bound-composition primitive for architecture-specific certifiers.
// Caller must supply a proven finite Lipschitz/amplification bound for each operator.
struct BoundState {
    double epsilon = 0.0;
    bool complete = true;

    void inject(double local_error);
    void propagate(double proven_lipschitz, double local_error = 0.0);
};

} // namespace decoda
