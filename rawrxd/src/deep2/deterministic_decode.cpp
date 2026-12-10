#include "deterministic_decode.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <thread>

namespace deep2 {

float dot_fixed_order(const float* a, const float* b, std::size_t n) noexcept {
    float acc = 0.0f;
    for (std::size_t i = 0; i < n; ++i) {
        const float p = a[i] * b[i];
        acc = acc + p;
    }
    return acc;
}

void gemv_row_invariant(
    const MatrixView& w,
    const float* x,
    MutableVectorView y) noexcept {

    const std::size_t count = std::min(w.rows, y.size);
    for (std::size_t r = 0; r < count; ++r) {
        y.data[r] = dot_fixed_order(w.row(r), x, w.cols);
    }
}

void reduce_rank_order(
    const std::vector<const float*>& partials,
    std::size_t elements,
    float* out) noexcept {

    for (std::size_t i = 0; i < elements; ++i) {
        float acc = 0.0f;
        for (std::size_t rank = 0; rank < partials.size(); ++rank) {
            acc = acc + partials[rank][i];
        }
        out[i] = acc;
    }
}

void reduce_rank_order_f64(
    const std::vector<const float*>& partials,
    std::size_t elements,
    float* out) noexcept {

    for (std::size_t i = 0; i < elements; ++i) {
        double acc = 0.0;
        for (std::size_t rank = 0; rank < partials.size(); ++rank) {
            acc += static_cast<double>(partials[rank][i]);
        }
        out[i] = static_cast<float>(acc);
    }
}

Token argmax_stable(const float* logits, std::size_t n) noexcept {
    if (!logits || n == 0) return static_cast<Token>(-1);

    Token best = -1;
    float bestv = -std::numeric_limits<float>::infinity();

    for (std::size_t i = 0; i < n; ++i) {
        const float v = logits[i];
        if (std::isnan(v)) continue;
        if (best < 0 || v > bestv) {
            best = static_cast<Token>(i);
            bestv = v;
        }
    }
    return best;
}

void ScalarDeterministicBackend::gemv(
    const MatrixView& w, const float* x, MutableVectorView y) {
    gemv_row_invariant(w, x, y);
}

void ScalarDeterministicBackend::reduce(
    const std::vector<const float*>& partials,
    std::size_t elements,
    float* out) {
    reduce_rank_order(partials, elements, out);
}

StaticRowExecutor::StaticRowExecutor(std::size_t workers) {
    if (workers == 0) {
        workers = std::thread::hardware_concurrency();
        if (workers == 0) workers = 1;
    }
    workers_ = workers;
}

void StaticRowExecutor::gemv(
    const MatrixView& w,
    const float* x,
    MutableVectorView y) const {

    const std::size_t rows = std::min(w.rows, y.size);
    if (rows == 0) return;

    const std::size_t wc = std::min(workers_, rows);
    if (wc <= 1) {
        gemv_row_invariant(w, x, y);
        return;
    }

    std::vector<std::thread> threads;
    threads.reserve(wc);

    for (std::size_t worker = 0; worker < wc; ++worker) {
        const std::size_t begin = (rows * worker) / wc;
        const std::size_t end   = (rows * (worker + 1)) / wc;

        threads.emplace_back([=, &w, &y]() {
            for (std::size_t r = begin; r < end; ++r) {
                y.data[r] = dot_fixed_order(w.row(r), x, w.cols);
            }
        });
    }

    for (auto& t : threads) t.join();
}

void DecodeSchedule::reserve(std::size_t n) {
    ops_.reserve(n);
}

void DecodeSchedule::add(std::uint64_t semantic_id, std::function<void()> op) {
    if (!op) throw std::invalid_argument("DecodeSchedule::add: empty op");
    ops_.push_back(CapturedOp{semantic_id, std::move(op)});
}

void DecodeSchedule::clear() noexcept {
    ops_.clear();
}

std::size_t DecodeSchedule::size() const noexcept {
    return ops_.size();
}

std::uint64_t DecodeSchedule::signature() const noexcept {
    std::uint64_t h = 1469598103934665603ull;
    for (const auto& op : ops_) {
        const std::uint64_t v = op.semantic_id;
        for (unsigned shift = 0; shift < 64; shift += 8) {
            const auto byte = static_cast<std::uint8_t>((v >> shift) & 0xffu);
            h ^= byte;
            h *= 1099511628211ull;
        }
    }
    return h;
}

bool DecodeSchedule::validate(std::uint64_t expected_signature) const noexcept {
    return signature() == expected_signature;
}

void DecodeSchedule::replay() const {
    for (const auto& op : ops_) {
        op.invoke();
    }
}

SpeculativeResult speculative_verify(
    DecodeState& verifier_state,
    Token previous,
    std::size_t max_draft_tokens,
    const DraftProposal& draft,
    const VerifyStep& verify) {

    if (!draft || !verify)
        throw std::invalid_argument("speculative_verify: callback missing");

    SpeculativeResult result;
    if (max_draft_tokens == 0) return result;

    auto proposal = draft(verifier_state, previous, max_draft_tokens);
    if (proposal.size() > max_draft_tokens) {
        proposal.resize(max_draft_tokens);
    }
    result.proposed = proposal.size();
    if (proposal.empty()) return result;

    auto trial = verifier_state.clone();
    if (!trial)
        throw std::runtime_error("speculative_verify: clone returned null");

    Token prev = previous;

    for (std::size_t i = 0; i < proposal.size(); ++i) {
        const Token authority = verify(*trial, prev);

        if (authority == proposal[i]) {
            result.emitted.push_back(authority);
            ++result.accepted;
            prev = authority;
            continue;
        }

        result.emitted.push_back(authority);
        result.mismatch = true;
        verifier_state.assign_from(*trial);
        return result;
    }

    verifier_state.assign_from(*trial);
    return result;
}

std::uint64_t fnv1a64_bytes(const void* data, std::size_t bytes) noexcept {
    const auto* p = static_cast<const std::uint8_t*>(data);
    std::uint64_t h = 1469598103934665603ull;
    for (std::size_t i = 0; i < bytes; ++i) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    return h;
}

std::uint64_t hash_f32(const float* data, std::size_t count) noexcept {
    return fnv1a64_bytes(data, count * sizeof(float));
}

std::uint64_t hash_tokens(const Token* data, std::size_t count) noexcept {
    return fnv1a64_bytes(data, count * sizeof(Token));
}

} // namespace deep2
