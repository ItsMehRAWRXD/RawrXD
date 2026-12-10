#include "decoda/deep2_bridge.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <utility>

namespace decoda {

namespace {
constexpr std::array<char, 8> kBankMagic{{'D','C','D','B','A','N','K','1'}};
constexpr std::uint32_t kBankVersion = 1;
constexpr std::uint32_t kMaxBankEntries = 1u << 20;
constexpr std::uint32_t kMaxTensorNameBytes = 4096;
constexpr std::uint64_t kMaxTensorPayloadBytes = 1ull << 40;

std::uint64_t bankFnv1a64(const std::uint8_t* data, std::size_t bytes) {
    std::uint64_t h = 14695981039346656037ull;
    for (std::size_t i = 0; i < bytes; ++i) {
        h ^= data[i];
        h *= 1099511628211ull;
    }
    return h;
}

template <typename T>
void appendPod(std::vector<std::uint8_t>& out, const T& v) {
    const auto* p = reinterpret_cast<const std::uint8_t*>(&v);
    out.insert(out.end(), p, p + sizeof(T));
}

template <typename T>
bool takePod(const std::vector<std::uint8_t>& in, std::size_t& off, T& v) {
    if (off > in.size() || in.size() - off < sizeof(T)) return false;
    std::memcpy(&v, in.data() + off, sizeof(T));
    off += sizeof(T);
    return true;
}
}


void PrecisionSession::begin(std::uint32_t available_planes,
                             bool outliers_available,
                             bool exact_available,
                             const RuntimePolicy& policy) {
    available_planes_ = available_planes;
    outliers_available_ = outliers_available;
    exact_available_ = exact_available;
    policy_ = policy;
    if (!std::isfinite(policy_.requested_quality)) policy_.requested_quality = 0.0;
    policy_.requested_quality = std::max(0.0, std::min(1.0, policy_.requested_quality));

    state_ = {};
    state_.label = policy_.label;
    receipt_ = {};
    probe_ = {};
    committed_ = false;

    if (policy_.requested_quality >= 0.15 && outliers_available_)
        state_.include_outliers = true;
    if (policy_.requested_quality >= 0.30 && available_planes_) {
        const double x = (policy_.requested_quality - 0.30) / 0.70;
        const auto desired = static_cast<std::uint32_t>(
            std::ceil(std::max(0.0, std::min(1.0, x)) * available_planes_));
        state_.residual_planes = std::min(desired, available_planes_);
        if (state_.residual_planes) state_.include_outliers = outliers_available_;
    }
    // A quality request of 1.0 means start at exact when available. It still
    // does not commit until observeExactLogits() is called.
    if (policy_.requested_quality >= 1.0 && exact_available_)
        state_.exact = true;
}

RuntimeAction PrecisionSession::refineOrRequireExact() {
    if (committed_) return RuntimeAction::Commit;

    if (state_.exact)
        return RuntimeAction::ExactRequired;

    if (outliers_available_ && !state_.include_outliers) {
        state_.include_outliers = true;
        ++receipt_.refinements;
        return RuntimeAction::Refine;
    }

    if (state_.residual_planes < available_planes_) {
        state_.include_outliers = outliers_available_;
        ++state_.residual_planes;
        ++receipt_.refinements;
        return RuntimeAction::Refine;
    }

    if (exact_available_) {
        state_.exact = true;
        state_.include_outliers = outliers_available_;
        state_.residual_planes = available_planes_;
        ++receipt_.refinements;
        return RuntimeAction::ExactRequired;
    }

    return RuntimeAction::Error;
}

RuntimeAction PrecisionSession::observeCertifiedLogits(const float* logits,
                                                        std::uint32_t count,
                                                        double epsilon,
                                                        bool bound_complete) {
    if (committed_) return RuntimeAction::Commit;
    ++receipt_.passes;

    if (state_.exact)
        return RuntimeAction::ExactRequired;

    if (!bound_complete || !std::isfinite(epsilon) || epsilon < 0.0)
        return refineOrRequireExact();

    const auto d = DecisionGate::evaluate(logits, count,
        static_cast<float>(epsilon), Evidence::CertifiedBound);
    receipt_.final_margin = d.margin;
    receipt_.final_epsilon = epsilon;
    receipt_.final_evidence = Evidence::CertifiedBound;
    if (d.commit) {
        committed_ = true;
        ++receipt_.certified_commits;
        receipt_.final_planes = state_.residual_planes;
        receipt_.used_outliers = state_.include_outliers;
        return RuntimeAction::Commit;
    }
    return refineOrRequireExact();
}

RuntimeAction PrecisionSession::observeStatisticalLogits(const float* approximate_logits,
                                                          const float* authoritative_logits,
                                                          std::uint32_t count) {
    if (committed_) return RuntimeAction::Commit;
    ++receipt_.passes;
    ++receipt_.statistical_observations;
    probe_.observe(approximate_logits, authoritative_logits, count);
    receipt_.final_evidence = Evidence::StatisticalProbe;
    // Statistical evidence is telemetry only. It never commits.
    return refineOrRequireExact();
}

RuntimeAction PrecisionSession::observeExactLogits(const float* logits,
                                                    std::uint32_t count) {
    if (!state_.exact || !exact_available_) return RuntimeAction::Error;
    ++receipt_.passes;
    const auto d = DecisionGate::exact(logits, count);
    committed_ = true;
    ++receipt_.exact_commits;
    receipt_.final_planes = available_planes_;
    receipt_.used_outliers = outliers_available_;
    receipt_.used_exact = true;
    receipt_.final_margin = d.margin;
    receipt_.final_epsilon = 0.0;
    receipt_.final_evidence = Evidence::ExactFallback;
    return RuntimeAction::Commit;
}

bool TensorBank::add(const std::string& name, Tensor tensor) {
    if (name.empty() || !tensor.valid()) return false;
    for (auto& e : entries_) {
        if (e.name == name) {
            e.tensor = std::move(tensor);
            return true;
        }
    }
    entries_.push_back({name, std::move(tensor)});
    return true;
}

bool TensorBank::encode(const std::string& name,
                        const float* source,
                        std::uint32_t rows,
                        std::uint32_t cols,
                        const BuildOptions& options) {
    if (name.empty()) return false;
    try {
        return add(name, Tensor::encode(source, rows, cols, options));
    } catch (...) {
        return false;
    }
}

bool TensorBank::load(const std::string& name,
                      const std::string& path,
                      std::string* error) {
    if (name.empty()) {
        if (error) *error = "empty tensor name";
        return false;
    }
    auto tensor = Tensor::load(path, error);
    return add(name, std::move(tensor));
}

bool TensorBank::save(const std::string& name,
                      const std::string& path,
                      std::string* error) const {
    const Tensor* t = find(name);
    if (!t) {
        if (error) *error = "tensor not found";
        return false;
    }
    return t->save(path, error);
}

bool TensorBank::saveArchive(const std::string& path, std::string* error) const {
    if (entries_.empty() || entries_.size() > kMaxBankEntries) {
        if (error) *error = "invalid archive entry count";
        return false;
    }

    std::vector<std::uint8_t> payload;
    for (const auto& e : entries_) {
        if (e.name.empty() || e.name.size() > kMaxTensorNameBytes || !e.tensor.valid()) {
            if (error) *error = "invalid tensor entry";
            return false;
        }
        std::string tensor_error;
        const auto blob = e.tensor.serialize(&tensor_error);
        if (blob.empty() || blob.size() > kMaxTensorPayloadBytes) {
            if (error) *error = tensor_error.empty() ? "invalid tensor payload" : tensor_error;
            return false;
        }
        const auto name_len = static_cast<std::uint32_t>(e.name.size());
        const auto blob_len = static_cast<std::uint64_t>(blob.size());
        appendPod(payload, name_len);
        payload.insert(payload.end(), e.name.begin(), e.name.end());
        appendPod(payload, blob_len);
        payload.insert(payload.end(), blob.begin(), blob.end());
    }

    const std::uint64_t fingerprint = bankFnv1a64(payload.data(), payload.size());
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) {
        if (error) *error = "cannot open archive output";
        return false;
    }
    const auto count = static_cast<std::uint32_t>(entries_.size());
    f.write(kBankMagic.data(), static_cast<std::streamsize>(kBankMagic.size()));
    f.write(reinterpret_cast<const char*>(&kBankVersion), sizeof(kBankVersion));
    f.write(reinterpret_cast<const char*>(&count), sizeof(count));
    f.write(reinterpret_cast<const char*>(&fingerprint), sizeof(fingerprint));
    f.write(reinterpret_cast<const char*>(payload.data()),
            static_cast<std::streamsize>(payload.size()));
    if (!f) {
        if (error) *error = "archive write failure";
        return false;
    }
    return true;
}

bool TensorBank::loadArchive(const std::string& path, std::string* error) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        if (error) *error = "cannot open archive input";
        return false;
    }
    const std::streamoff end = f.tellg();
    constexpr std::size_t header_bytes = 8 + 4 + 4 + 8;
    if (end < static_cast<std::streamoff>(header_bytes) ||
        static_cast<std::uint64_t>(end) > (1ull << 41)) {
        if (error) *error = "invalid archive size";
        return false;
    }
    f.seekg(0, std::ios::beg);
    std::vector<std::uint8_t> all(static_cast<std::size_t>(end));
    f.read(reinterpret_cast<char*>(all.data()), end);
    if (!f) {
        if (error) *error = "archive read failure";
        return false;
    }

    std::size_t off = 0;
    if (std::memcmp(all.data(), kBankMagic.data(), kBankMagic.size()) != 0) {
        if (error) *error = "invalid archive magic";
        return false;
    }
    off += kBankMagic.size();
    std::uint32_t version = 0, count = 0;
    std::uint64_t expected_fingerprint = 0;
    if (!takePod(all, off, version) || version != kBankVersion ||
        !takePod(all, off, count) || count == 0 || count > kMaxBankEntries ||
        !takePod(all, off, expected_fingerprint)) {
        if (error) *error = "invalid archive header";
        return false;
    }
    const std::uint64_t actual_fingerprint =
        bankFnv1a64(all.data() + off, all.size() - off);
    if (actual_fingerprint != expected_fingerprint) {
        if (error) *error = "archive fingerprint mismatch";
        return false;
    }

    TensorBank temp;
    for (std::uint32_t i = 0; i < count; ++i) {
        std::uint32_t name_len = 0;
        if (!takePod(all, off, name_len) || name_len == 0 ||
            name_len > kMaxTensorNameBytes || off > all.size() ||
            all.size() - off < name_len) {
            if (error) *error = "invalid archive tensor name";
            return false;
        }
        std::string name(reinterpret_cast<const char*>(all.data() + off), name_len);
        off += name_len;
        if (temp.find(name)) {
            if (error) *error = "duplicate archive tensor name";
            return false;
        }

        std::uint64_t blob_len = 0;
        if (!takePod(all, off, blob_len) || blob_len == 0 ||
            blob_len > kMaxTensorPayloadBytes || off > all.size() ||
            blob_len > all.size() - off) {
            if (error) *error = "invalid archive tensor payload length";
            return false;
        }
        std::string tensor_error;
        auto tensor = Tensor::deserialize(all.data() + off,
                                          static_cast<std::size_t>(blob_len),
                                          &tensor_error);
        if (!tensor.valid() || !temp.add(name, std::move(tensor))) {
            if (error) *error = tensor_error.empty() ? "invalid archive tensor" : tensor_error;
            return false;
        }
        off += static_cast<std::size_t>(blob_len);
    }
    if (off != all.size()) {
        if (error) *error = "trailing archive bytes";
        return false;
    }
    entries_ = std::move(temp.entries_);
    return true;
}

std::vector<std::string> TensorBank::names() const {
    std::vector<std::string> out;
    out.reserve(entries_.size());
    for (const auto& e : entries_) out.push_back(e.name);
    return out;
}

const Tensor* TensorBank::find(const std::string& name) const noexcept {
    for (const auto& e : entries_)
        if (e.name == name) return &e.tensor;
    return nullptr;
}

Tensor* TensorBank::find(const std::string& name) noexcept {
    for (auto& e : entries_)
        if (e.name == name) return &e.tensor;
    return nullptr;
}

MatvecResult executeMatvec(const TensorBank& bank,
                           const FidelityState& state,
                           const std::string& tensor_name,
                           const float* x,
                           float* y,
                           std::uint32_t rows,
                           std::uint32_t cols,
                           ExactMatvecFn exact_fn,
                           void* exact_context) {
    MatvecResult r;
    if (!x || !y || rows == 0 || cols == 0 || tensor_name.empty()) return r;

    const Tensor* t = bank.find(tensor_name);
    if (!state.exact && t && t->rows() == rows && t->cols() == cols) {
        try {
            t->matvec(x, y, state);
            const double b = t->outputInfErrorBound(x, state);
            r.ok = std::isfinite(b);
            r.used_decoda = r.ok;
            r.used_exact = false;
            r.bound_complete = r.ok;
            r.output_error_bound = r.ok ? b : std::numeric_limits<double>::infinity();
            return r;
        } catch (...) {
            return r;
        }
    }

    // Exact authority is delegated to Deep2's existing operator so accumulation,
    // quant arithmetic, and backend semantics remain identical to the source model.
    if (exact_fn && exact_fn(exact_context, tensor_name.c_str(), x, y, rows, cols)) {
        r.ok = true;
        r.used_exact = true;
        r.bound_complete = true;
        r.output_error_bound = 0.0;
    }
    return r;
}

} // namespace decoda
