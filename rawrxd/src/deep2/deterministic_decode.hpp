#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace deep2 {

using Token = std::int32_t;

struct MatrixView {
    const float* data = nullptr;
    std::size_t rows = 0;
    std::size_t cols = 0;
    std::size_t stride = 0;
    const float* row(std::size_t r) const noexcept { return data + r * stride; }
};

struct MutableVectorView {
    float* data = nullptr;
    std::size_t size = 0;
};

float dot_fixed_order(const float* a, const float* b, std::size_t n) noexcept;

void gemv_row_invariant(
    const MatrixView& w,
    const float* x,
    MutableVectorView y) noexcept;

void reduce_rank_order(
    const std::vector<const float*>& partials,
    std::size_t elements,
    float* out) noexcept;

void reduce_rank_order_f64(
    const std::vector<const float*>& partials,
    std::size_t elements,
    float* out) noexcept;

Token argmax_stable(const float* logits, std::size_t n) noexcept;

// -----------------------------
// Backend-independent execution
// -----------------------------

class IDeterministicBackend {
public:
    virtual ~IDeterministicBackend() = default;

    virtual const char* name() const noexcept = 0;

    // Backend must preserve row semantics: each output row has one deterministic
    // arithmetic order independent of worker scheduling.
    virtual void gemv(
        const MatrixView& w,
        const float* x,
        MutableVectorView y) = 0;

    // Backend must preserve rank order exactly.
    virtual void reduce(
        const std::vector<const float*>& partials,
        std::size_t elements,
        float* out) = 0;
};

class ScalarDeterministicBackend final : public IDeterministicBackend {
public:
    const char* name() const noexcept override { return "scalar-fixed-order"; }
    void gemv(const MatrixView& w, const float* x, MutableVectorView y) override;
    void reduce(const std::vector<const float*>& partials,
                std::size_t elements,
                float* out) override;
};

// ------------------------------------
// Deterministic static row partitioner
// ------------------------------------

// This executor does not use a task-stealing queue.
// Worker k always receives the same half-open row interval for the same
// (rows, workers) pair. Per-row arithmetic remains fixed-order.
class StaticRowExecutor {
public:
    explicit StaticRowExecutor(std::size_t workers = 0);

    std::size_t workers() const noexcept { return workers_; }

    void gemv(
        const MatrixView& w,
        const float* x,
        MutableVectorView y) const;

private:
    std::size_t workers_;
};

// -----------------------------
// Captured decode schedule
// -----------------------------

struct CapturedOp {
    std::uint64_t semantic_id = 0;
    std::function<void()> invoke;
};

class DecodeSchedule {
public:
    void reserve(std::size_t n);
    void add(std::uint64_t semantic_id, std::function<void()> op);
    void clear() noexcept;

    std::size_t size() const noexcept;
    std::uint64_t signature() const noexcept;

    // Fails closed if signature no longer matches captured semantic sequence.
    bool validate(std::uint64_t expected_signature) const noexcept;
    void replay() const;

private:
    std::vector<CapturedOp> ops_;
};

// -----------------------------
// State and speculative decode
// -----------------------------

struct DecodeState {
    virtual ~DecodeState() = default;
    virtual std::unique_ptr<DecodeState> clone() const = 0;
    virtual void assign_from(const DecodeState& other) = 0;
};

using VerifyStep = std::function<Token(DecodeState& state, Token previous)>;

using DraftProposal = std::function<
    std::vector<Token>(const DecodeState& verifier_state,
                       Token previous,
                       std::size_t max_tokens)>;

struct SpeculativeResult {
    std::vector<Token> emitted;
    std::size_t proposed = 0;
    std::size_t accepted = 0;
    bool mismatch = false;
};

SpeculativeResult speculative_verify(
    DecodeState& verifier_state,
    Token previous,
    std::size_t max_draft_tokens,
    const DraftProposal& draft,
    const VerifyStep& verify);

// -----------------------------
// Exactness / provenance helpers
// -----------------------------

std::uint64_t fnv1a64_bytes(const void* data, std::size_t bytes) noexcept;
std::uint64_t hash_f32(const float* data, std::size_t count) noexcept;
std::uint64_t hash_tokens(const Token* data, std::size_t count) noexcept;

struct ExactnessRecord {
    std::uint64_t tensor_hash = 0;
    std::uint64_t token_hash = 0;
    std::uint64_t schedule_signature = 0;

    bool operator==(const ExactnessRecord& rhs) const noexcept {
        return tensor_hash == rhs.tensor_hash &&
               token_hash == rhs.token_hash &&
               schedule_signature == rhs.schedule_signature;
    }
    bool operator!=(const ExactnessRecord& rhs) const noexcept {
        return !(*this == rhs);
    }
};

} // namespace deep2
