#include "decoda/decoda.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <sstream>
#include <type_traits>

namespace decoda {
namespace {

constexpr std::array<char, 8> kMagic{{'D','E','C','O','D','A','0','1'}};
constexpr std::uint32_t kVersion = 1;
constexpr std::uint32_t kMaxResidualBits = 16;

std::uint64_t fnv1a64(const void* data, std::size_t bytes) {
    const auto* p = static_cast<const std::uint8_t*>(data);
    std::uint64_t h = 14695981039346656037ull;
    for (std::size_t i = 0; i < bytes; ++i) {
        h ^= p[i];
        h *= 1099511628211ull;
    }
    return h;
}

template <typename T>
bool allFinite(const std::vector<T>& v) {
    for (const auto& x : v) {
        if (!std::isfinite(static_cast<double>(x))) return false;
    }
    return true;
}

inline void setBit(std::vector<std::uint8_t>& v, std::uint64_t i, bool on) {
    const std::size_t b = static_cast<std::size_t>(i >> 3);
    const std::uint8_t mask = static_cast<std::uint8_t>(1u << (i & 7u));
    if (on) v[b] = static_cast<std::uint8_t>(v[b] | mask);
    else    v[b] = static_cast<std::uint8_t>(v[b] & ~mask);
}

inline bool getBit(const std::vector<std::uint8_t>& v, std::uint64_t i) {
    const std::size_t b = static_cast<std::size_t>(i >> 3);
    if (b >= v.size()) return false;
    return (v[b] & static_cast<std::uint8_t>(1u << (i & 7u))) != 0;
}

template <typename T>
bool writePod(std::ostream& f, const T& x) {
    static_assert(std::is_trivially_copyable<T>::value, "POD required");
    f.write(reinterpret_cast<const char*>(&x), sizeof(T));
    return !!f;
}

template <typename T>
bool readPod(std::istream& f, T& x) {
    static_assert(std::is_trivially_copyable<T>::value, "POD required");
    f.read(reinterpret_cast<char*>(&x), sizeof(T));
    return !!f;
}

template <typename T>
bool writeVector(std::ostream& f, const std::vector<T>& v) {
    const std::uint64_t n = static_cast<std::uint64_t>(v.size());
    if (!writePod(f, n)) return false;
    if (n) f.write(reinterpret_cast<const char*>(v.data()),
                   static_cast<std::streamsize>(n * sizeof(T)));
    return !!f;
}

template <typename T>
bool readVector(std::istream& f, std::vector<T>& v, std::uint64_t hard_max) {
    std::uint64_t n = 0;
    if (!readPod(f, n) || n > hard_max) return false;
    v.resize(static_cast<std::size_t>(n));
    if (n) f.read(reinterpret_cast<char*>(v.data()),
                  static_cast<std::streamsize>(n * sizeof(T)));
    return !!f;
}

std::pair<std::uint32_t, std::uint32_t>
topTwo(const float* logits, std::uint32_t n) {
    std::uint32_t a = 0, b = 1;
    if (logits[b] > logits[a]) std::swap(a, b);
    for (std::uint32_t i = 2; i < n; ++i) {
        if (logits[i] > logits[a]) {
            b = a;
            a = i;
        } else if (logits[i] > logits[b]) {
            b = i;
        }
    }
    return {a, b};
}

} // namespace

Tensor Tensor::encode(const float* source,
                      std::uint32_t rows,
                      std::uint32_t cols,
                      const BuildOptions& options) {
    if (!source || rows == 0 || cols == 0)
        throw std::invalid_argument("decoda: invalid source matrix");
    if (options.block_size == 0)
        throw std::invalid_argument("decoda: block_size must be > 0");
    if (options.residual_bits == 0 || options.residual_bits > kMaxResidualBits)
        throw std::invalid_argument("decoda: residual_bits must be 1..16");

    const std::uint64_t input_n = static_cast<std::uint64_t>(rows) * cols;
    for (std::uint64_t i = 0; i < input_n; ++i) {
        if (!std::isfinite(source[i]))
            throw std::invalid_argument("decoda: source contains non-finite weight");
    }

    Tensor t;
    t.rows_ = rows;
    t.cols_ = cols;
    t.block_size_ = options.block_size;
    t.residual_bits_ = options.residual_bits;

    const std::uint64_t n = static_cast<std::uint64_t>(rows) * cols;
    if (n > (std::numeric_limits<std::size_t>::max() / sizeof(float)))
        throw std::overflow_error("decoda: tensor too large");
    t.source_fnv1a64_ = fnv1a64(source, static_cast<std::size_t>(n) * sizeof(float));

    const std::uint64_t blocks = (n + t.block_size_ - 1) / t.block_size_;
    t.alpha_.resize(static_cast<std::size_t>(blocks), 0.0f);

    // 5 balanced ternary symbols per byte. Code 0=-1, 1=0, 2=+1.
    t.trits5_.assign(static_cast<std::size_t>((n + 4) / 5), 0);

    std::vector<float> base(static_cast<std::size_t>(n), 0.0f);
    std::vector<float> residual(static_cast<std::size_t>(n), 0.0f);

    // Two deterministic Lloyd-like refinement passes for the ternary scale.
    for (std::uint64_t b = 0; b < blocks; ++b) {
        const std::uint64_t begin = b * t.block_size_;
        const std::uint64_t end = std::min<std::uint64_t>(n, begin + t.block_size_);
        double mean_abs = 0.0;
        for (std::uint64_t i = begin; i < end; ++i)
            mean_abs += std::fabs(static_cast<double>(source[i]));
        float alpha = static_cast<float>(mean_abs / std::max<std::uint64_t>(1, end - begin));
        if (!(alpha > 0.0f)) alpha = 0.0f;

        for (int pass = 0; pass < 2 && alpha > 0.0f; ++pass) {
            const float threshold = 0.5f * alpha;
            double sum_abs = 0.0;
            std::uint64_t nz = 0;
            for (std::uint64_t i = begin; i < end; ++i) {
                if (std::fabs(source[i]) >= threshold) {
                    sum_abs += std::fabs(static_cast<double>(source[i]));
                    ++nz;
                }
            }
            if (nz) alpha = static_cast<float>(sum_abs / nz);
        }
        t.alpha_[static_cast<std::size_t>(b)] = alpha;

        const float threshold = 0.5f * alpha;
        for (std::uint64_t i = begin; i < end; ++i) {
            std::uint8_t code = 1; // zero
            float q = 0.0f;
            if (alpha > 0.0f && source[i] >= threshold) {
                code = 2; q = alpha;
            } else if (alpha > 0.0f && source[i] <= -threshold) {
                code = 0; q = -alpha;
            }
            base[static_cast<std::size_t>(i)] = q;
            residual[static_cast<std::size_t>(i)] = source[i] - q;

            const std::size_t byte_i = static_cast<std::size_t>(i / 5);
            const std::uint32_t slot = static_cast<std::uint32_t>(i % 5);
            static constexpr std::uint8_t pow3[5] = {1,3,9,27,81};
            t.trits5_[byte_i] = static_cast<std::uint8_t>(
                t.trits5_[byte_i] + code * pow3[slot]);
        }
    }

    // Sparse outliers are exact residual corrections relative to the ternary base.
    t.outlier_row_ptr_.assign(static_cast<std::size_t>(rows) + 1, 0);
    std::vector<std::uint8_t> is_outlier(static_cast<std::size_t>(n), 0);
    if (options.outlier_sigma > 0.0f) {
        for (std::uint32_t r = 0; r < rows; ++r) {
            double sq = 0.0;
            const std::uint64_t start = static_cast<std::uint64_t>(r) * cols;
            for (std::uint32_t c = 0; c < cols; ++c) {
                const double x = residual[static_cast<std::size_t>(start + c)];
                sq += x * x;
            }
            const double rms = std::sqrt(sq / std::max<std::uint32_t>(1, cols));
            const double threshold = static_cast<double>(options.outlier_sigma) * rms;
            for (std::uint32_t c = 0; c < cols; ++c) {
                const std::uint64_t i = start + c;
                const float rv = residual[static_cast<std::size_t>(i)];
                if (rms > 0.0 && std::fabs(static_cast<double>(rv)) > threshold) {
                    is_outlier[static_cast<std::size_t>(i)] = 1;
                    t.outlier_col_.push_back(c);
                    t.outlier_value_.push_back(rv);
                }
            }
            t.outlier_row_ptr_[static_cast<std::size_t>(r) + 1] =
                static_cast<std::uint32_t>(t.outlier_col_.size());
        }
    }

    // Residual after sparse exact corrections.
    std::vector<float> rem(static_cast<std::size_t>(n), 0.0f);
    t.residual_scale_.assign(rows, 0.0f);
    for (std::uint32_t r = 0; r < rows; ++r) {
        const std::uint64_t start = static_cast<std::uint64_t>(r) * cols;
        float mx = 0.0f;
        for (std::uint32_t c = 0; c < cols; ++c) {
            const std::uint64_t i = start + c;
            if (!is_outlier[static_cast<std::size_t>(i)])
                rem[static_cast<std::size_t>(i)] = residual[static_cast<std::size_t>(i)];
            mx = std::max(mx, std::fabs(rem[static_cast<std::size_t>(i)]));
        }
        t.residual_scale_[r] = mx;
    }

    const std::size_t bitset_bytes = static_cast<std::size_t>((n + 7) / 8);
    t.residual_sign_.assign(bitset_bytes, 0);
    t.residual_planes_.assign(bitset_bytes * t.residual_bits_, 0);

    const std::uint32_t qmax = (1u << t.residual_bits_) - 1u;
    std::vector<std::uint32_t> qmag(static_cast<std::size_t>(n), 0);
    for (std::uint32_t r = 0; r < rows; ++r) {
        const float scale = t.residual_scale_[r];
        const std::uint64_t start = static_cast<std::uint64_t>(r) * cols;
        for (std::uint32_t c = 0; c < cols; ++c) {
            const std::uint64_t i = start + c;
            const float rv = rem[static_cast<std::size_t>(i)];
            setBit(t.residual_sign_, i, std::signbit(rv));
            std::uint32_t q = 0;
            if (scale > 0.0f) {
                double z = std::fabs(static_cast<double>(rv)) / scale;
                q = static_cast<std::uint32_t>(std::llround(z * qmax));
                q = std::min(q, qmax);
            }
            qmag[static_cast<std::size_t>(i)] = q;
            for (std::uint32_t p = 0; p < t.residual_bits_; ++p) {
                const std::uint32_t shift = t.residual_bits_ - 1u - p;
                const bool bit = ((q >> shift) & 1u) != 0;
                const std::size_t off = static_cast<std::size_t>(p) * bitset_bytes;
                const std::size_t bi = static_cast<std::size_t>(i >> 3);
                if (bit) {
                    t.residual_planes_[off + bi] = static_cast<std::uint8_t>(
                        t.residual_planes_[off + bi] | (1u << (i & 7u)));
                }
            }
        }
    }

    if (options.store_exact_f32)
        t.exact_source_.assign(source, source + static_cast<std::size_t>(n));

    // Precompute truthful error bounds for every stored progressive state.
    t.row_error_base_.assign(rows, 0.0);
    t.row_error_progressive_.assign(
        static_cast<std::size_t>(rows) * (t.residual_bits_ + 1u), 0.0);

    for (std::uint32_t r = 0; r < rows; ++r) {
        const std::uint64_t start = static_cast<std::uint64_t>(r) * cols;
        for (std::uint32_t c = 0; c < cols; ++c) {
            const std::uint64_t i = start + c;
            const double src = source[i];
            t.row_error_base_[r] += std::fabs(src - base[static_cast<std::size_t>(i)]);
        }
    }

    for (std::uint32_t p = 0; p <= t.residual_bits_; ++p) {
        FidelityState s;
        s.include_outliers = true;
        s.residual_planes = p;
        for (std::uint32_t r = 0; r < rows; ++r) {
            double e = 0.0;
            for (std::uint32_t c = 0; c < cols; ++c) {
                const std::uint64_t i = static_cast<std::uint64_t>(r) * cols + c;
                const double w = static_cast<double>(t.baseWeight(i))
                               + static_cast<double>(t.sparseCorrection(r, c))
                               + static_cast<double>(t.progressiveResidual(r, c, p));
                e += std::fabs(static_cast<double>(source[i]) - w);
            }
            t.row_error_progressive_[static_cast<std::size_t>(p) * rows + r] = e;
        }
    }

    return t;
}

bool Tensor::valid() const noexcept {
    if (!rows_ || !cols_ || !block_size_ || !residual_bits_ ||
        residual_bits_ > kMaxResidualBits) return false;
    const std::uint64_t n = static_cast<std::uint64_t>(rows_) * cols_;
    if (alpha_.size() != static_cast<std::size_t>((n + block_size_ - 1) / block_size_))
        return false;
    if (trits5_.size() != static_cast<std::size_t>((n + 4) / 5)) return false;
    for (std::uint8_t b : trits5_) if (b > 242u) return false;
    if (!allFinite(alpha_)) return false;
    for (float a : alpha_) if (a < 0.0f) return false;

    if (outlier_row_ptr_.size() != static_cast<std::size_t>(rows_) + 1) return false;
    if (outlier_col_.size() != outlier_value_.size()) return false;
    if (outlier_row_ptr_.empty() || outlier_row_ptr_.front() != 0u ||
        outlier_row_ptr_.back() != outlier_col_.size()) return false;
    if (!allFinite(outlier_value_)) return false;
    for (std::uint32_t r = 0; r < rows_; ++r) {
        const std::uint32_t begin = outlier_row_ptr_[r];
        const std::uint32_t end = outlier_row_ptr_[r + 1];
        if (begin > end || end > outlier_col_.size()) return false;
        std::uint32_t prev = 0;
        bool have_prev = false;
        for (std::uint32_t i = begin; i < end; ++i) {
            const std::uint32_t c = outlier_col_[i];
            if (c >= cols_) return false;
            if (have_prev && c <= prev) return false;
            prev = c;
            have_prev = true;
        }
    }

    if (residual_scale_.size() != rows_) return false;
    if (!allFinite(residual_scale_)) return false;
    for (float a : residual_scale_) if (a < 0.0f) return false;
    const std::size_t bitset = static_cast<std::size_t>((n + 7) / 8);
    if (residual_sign_.size() != bitset) return false;
    if (residual_planes_.size() != bitset * residual_bits_) return false;

    if (!exact_source_.empty()) {
        if (exact_source_.size() != static_cast<std::size_t>(n) ||
            !allFinite(exact_source_)) return false;
        const auto fp = fnv1a64(exact_source_.data(), exact_source_.size() * sizeof(float));
        if (fp != source_fnv1a64_) return false;
    }

    if (row_error_base_.size() != rows_) return false;
    if (row_error_progressive_.size() !=
        static_cast<std::size_t>(rows_) * (residual_bits_ + 1u)) return false;
    if (!allFinite(row_error_base_) || !allFinite(row_error_progressive_)) return false;
    for (double e : row_error_base_) if (e < 0.0) return false;
    for (double e : row_error_progressive_) if (e < 0.0) return false;

    return true;
}

std::int8_t Tensor::tritAt(std::uint64_t flat) const noexcept {
    static constexpr std::uint8_t pow3[5] = {1,3,9,27,81};
    const std::size_t byte_i = static_cast<std::size_t>(flat / 5);
    const std::uint32_t slot = static_cast<std::uint32_t>(flat % 5);
    if (byte_i >= trits5_.size()) return 0;
    const std::uint8_t code = static_cast<std::uint8_t>(
        (trits5_[byte_i] / pow3[slot]) % 3u);
    return code == 0 ? -1 : (code == 2 ? 1 : 0);
}

bool Tensor::signAt(std::uint64_t flat) const noexcept {
    return getBit(residual_sign_, flat);
}

std::uint32_t Tensor::magnitudePrefix(std::uint64_t flat,
                                      std::uint32_t planes) const noexcept {
    planes = std::min(planes, residual_bits_);
    if (!planes) return 0;
    const std::uint64_t n = static_cast<std::uint64_t>(rows_) * cols_;
    const std::size_t bitset = static_cast<std::size_t>((n + 7) / 8);
    std::uint32_t q = 0;
    for (std::uint32_t p = 0; p < planes; ++p) {
        const std::size_t off = static_cast<std::size_t>(p) * bitset;
        const std::size_t bi = static_cast<std::size_t>(flat >> 3);
        const bool bit = (residual_planes_[off + bi] &
                          static_cast<std::uint8_t>(1u << (flat & 7u))) != 0;
        q = (q << 1u) | static_cast<std::uint32_t>(bit);
    }
    q <<= (residual_bits_ - planes); // unknown lower bits treated as zero
    return q;
}

float Tensor::baseWeight(std::uint64_t flat) const noexcept {
    const std::size_t block = static_cast<std::size_t>(flat / block_size_);
    return block < alpha_.size() ? alpha_[block] * static_cast<float>(tritAt(flat)) : 0.0f;
}

float Tensor::sparseCorrection(std::uint32_t row, std::uint32_t col) const noexcept {
    if (row + 1 >= outlier_row_ptr_.size()) return 0.0f;
    const std::uint32_t begin = outlier_row_ptr_[row];
    const std::uint32_t end = outlier_row_ptr_[row + 1];
    for (std::uint32_t i = begin; i < end; ++i) {
        if (outlier_col_[i] == col) return outlier_value_[i];
        if (outlier_col_[i] > col) break;
    }
    return 0.0f;
}

float Tensor::progressiveResidual(std::uint32_t row,
                                  std::uint32_t col,
                                  std::uint32_t planes) const noexcept {
    if (row >= rows_ || col >= cols_ || planes == 0) return 0.0f;
    const std::uint64_t flat = static_cast<std::uint64_t>(row) * cols_ + col;
    const std::uint32_t q = magnitudePrefix(flat, planes);
    const std::uint32_t qmax = (1u << residual_bits_) - 1u;
    if (!qmax || residual_scale_[row] == 0.0f) return 0.0f;
    float v = residual_scale_[row] * (static_cast<float>(q) / static_cast<float>(qmax));
    return signAt(flat) ? -v : v;
}

FidelityState Tensor::stateForQuality(double q, const std::string& label) const {
    if (!std::isfinite(q)) q = 0.0;
    q = std::max(0.0, std::min(1.0, q));
    FidelityState s;
    s.label = label;

    if (q < 0.15) return s; // ternary only
    s.include_outliers = true;
    if (q < 0.30) return s;

    if (q >= 1.0 && hasExactTail()) {
        s.exact = true;
        s.residual_planes = residual_bits_;
        return s;
    }

    const double x = (q - 0.30) / 0.70;
    s.residual_planes = std::min<std::uint32_t>(
        residual_bits_,
        static_cast<std::uint32_t>(std::ceil(x * residual_bits_)));
    return s;
}

bool Tensor::tryCheapestForMaxRowL1Error(double limit, FidelityState& out,
                                             const std::string& label) const {
    if (!std::isfinite(limit) || limit < 0.0)
        throw std::invalid_argument("decoda: error limit must be finite and non-negative");
    FidelityState s;
    s.label = label;
    if (maxRowL1WeightError(s) <= limit) { out = std::move(s); return true; }

    s.include_outliers = true;
    if (maxRowL1WeightError(s) <= limit) { out = std::move(s); return true; }

    for (std::uint32_t p = 1; p <= residual_bits_; ++p) {
        s.residual_planes = p;
        if (maxRowL1WeightError(s) <= limit) { out = std::move(s); return true; }
    }

    if (hasExactTail()) {
        s.exact = true;
        s.residual_planes = residual_bits_;
        // Never return success-shaped state without re-checking the exact state
        // against the same public bound contract used for approximate tiers.
        if (maxRowL1WeightError(s) <= limit) {
            out = std::move(s);
            return true;
        }
    }
    return false;
}

FidelityState Tensor::cheapestForMaxRowL1Error(double limit,
                                                const std::string& label) const {
    FidelityState s;
    if (!tryCheapestForMaxRowL1Error(limit, s, label))
        throw std::runtime_error(
            "decoda: requested error limit is not satisfiable by stored fidelity states");
    const double selected_error = maxRowL1WeightError(s);
    if (!std::isfinite(selected_error) || selected_error > limit)
        throw std::runtime_error(
            "decoda: internal precision selector violated requested error limit");
    return s;
}

float Tensor::reconstructedWeight(std::uint32_t row,
                                  std::uint32_t col,
                                  const FidelityState& state) const {
    if (row >= rows_ || col >= cols_)
        throw std::out_of_range("decoda: weight index out of range");
    const std::uint64_t flat = static_cast<std::uint64_t>(row) * cols_ + col;
    if (state.exact) {
        if (exact_source_.empty())
            throw std::runtime_error("decoda: exact tail not stored");
        return exact_source_[static_cast<std::size_t>(flat)];
    }
    float w = baseWeight(flat);
    if (state.include_outliers)
        w += sparseCorrection(row, col);
    if (state.include_outliers && state.residual_planes)
        w += progressiveResidual(row, col, state.residual_planes);
    return w;
}

void Tensor::matvec(const float* x, float* y, const FidelityState& state) const {
    if (!valid() || !x || !y)
        throw std::invalid_argument("decoda: invalid matvec argument");
    if (state.exact && exact_source_.empty())
        throw std::runtime_error("decoda: exact tail not stored");

    for (std::uint32_t r = 0; r < rows_; ++r) {
        double acc = 0.0;
        const std::uint64_t start = static_cast<std::uint64_t>(r) * cols_;
        if (state.exact) {
            for (std::uint32_t c = 0; c < cols_; ++c)
                acc += static_cast<double>(exact_source_[static_cast<std::size_t>(start + c)]) * x[c];
        } else {
            std::uint32_t oi = state.include_outliers ? outlier_row_ptr_[r] : 0;
            const std::uint32_t oe = state.include_outliers ? outlier_row_ptr_[r + 1] : 0;
            for (std::uint32_t c = 0; c < cols_; ++c) {
                const std::uint64_t flat = start + c;
                float w = baseWeight(flat);
                if (state.include_outliers && oi < oe && outlier_col_[oi] == c) {
                    w += outlier_value_[oi++];
                }
                if (state.include_outliers && state.residual_planes)
                    w += progressiveResidual(r, c, state.residual_planes);
                acc += static_cast<double>(w) * x[c];
            }
        }
        y[r] = static_cast<float>(acc);
    }
}

double Tensor::maxRowL1WeightError(const FidelityState& state) const {
    if (state.exact) return hasExactTail() ? 0.0 : std::numeric_limits<double>::infinity();
    if (!state.include_outliers) {
        return *std::max_element(row_error_base_.begin(), row_error_base_.end());
    }
    const std::uint32_t p = std::min(state.residual_planes, residual_bits_);
    const std::size_t off = static_cast<std::size_t>(p) * rows_;
    double mx = 0.0;
    for (std::uint32_t r = 0; r < rows_; ++r)
        mx = std::max(mx, row_error_progressive_[off + r]);
    return mx;
}

double Tensor::outputInfErrorBound(const float* x, const FidelityState& state) const {
    if (!x) return std::numeric_limits<double>::infinity();
    double xinf = 0.0;
    for (std::uint32_t c = 0; c < cols_; ++c) {
        if (!std::isfinite(x[c])) return std::numeric_limits<double>::infinity();
        xinf = std::max(xinf, std::fabs(static_cast<double>(x[c])));
    }
    const double e = maxRowL1WeightError(state) * xinf;
    return std::isfinite(e) ? e : std::numeric_limits<double>::infinity();
}

TensorStats Tensor::stats() const noexcept {
    TensorStats s;
    s.elements = static_cast<std::uint64_t>(rows_) * cols_;
    s.ternary_payload_bytes = trits5_.size();
    s.ternary_scale_bytes = alpha_.size() * sizeof(float);
    s.ternary_bytes = s.ternary_payload_bytes + s.ternary_scale_bytes;
    s.outlier_count = outlier_value_.size();
    s.outlier_bytes = outlier_row_ptr_.size() * sizeof(std::uint32_t)
                    + outlier_col_.size() * sizeof(std::uint32_t)
                    + outlier_value_.size() * sizeof(float);
    s.residual_sign_bytes = residual_sign_.size();
    s.residual_scale_bytes = residual_scale_.size() * sizeof(float);
    s.residual_payload_bytes = residual_planes_.size();
    s.residual_plane_bytes = s.residual_sign_bytes + s.residual_scale_bytes
                           + s.residual_payload_bytes;
    s.exact_tail_bytes = exact_source_.size() * sizeof(float);
    s.source_fnv1a64 = source_fnv1a64_;
    return s;
}

StorageStats Tensor::storageForState(const FidelityState& state,
                                     bool exact_tail_resident) const noexcept {
    StorageStats s;
    s.elements = static_cast<std::uint64_t>(rows_) * cols_;
    s.ternary_payload_bytes = trits5_.size();
    s.ternary_scale_bytes = alpha_.size() * sizeof(float);

    if (state.include_outliers || state.exact) {
        s.outlier_bytes = outlier_row_ptr_.size() * sizeof(std::uint32_t)
                        + outlier_col_.size() * sizeof(std::uint32_t)
                        + outlier_value_.size() * sizeof(float);
    }

    if ((state.include_outliers && state.residual_planes) || state.exact) {
        s.residual_sign_bytes = residual_sign_.size();
        s.residual_scale_bytes = residual_scale_.size() * sizeof(float);
        const std::uint64_t n = s.elements;
        const std::uint64_t one_plane = (n + 7u) / 8u;
        const std::uint32_t planes = state.exact
            ? residual_bits_
            : std::min(state.residual_planes, residual_bits_);
        s.residual_plane_bytes = one_plane * planes;
    }

    if (state.exact || exact_tail_resident)
        s.exact_tail_bytes = exact_source_.size() * sizeof(float);

    s.total_bytes = s.ternary_payload_bytes + s.ternary_scale_bytes
                  + s.outlier_bytes + s.residual_sign_bytes
                  + s.residual_scale_bytes + s.residual_plane_bytes
                  + s.exact_tail_bytes;
    if (s.elements)
        s.bits_per_weight = (static_cast<double>(s.total_bytes) * 8.0)
                          / static_cast<double>(s.elements);
    return s;
}

DecisionResult DecisionGate::evaluate(const float* logits,
                                      std::uint32_t count,
                                      float epsilon,
                                      Evidence evidence) {
    if (!logits || count < 2)
        throw std::invalid_argument("decoda: at least two logits required");
    if (!(epsilon >= 0.0f) || !std::isfinite(epsilon))
        throw std::invalid_argument("decoda: epsilon must be finite and non-negative");
    for (std::uint32_t i = 0; i < count; ++i) {
        if (!std::isfinite(logits[i]))
            throw std::invalid_argument("decoda: logits must be finite");
    }

    const auto [a, b] = topTwo(logits, count);
    DecisionResult r;
    r.top1 = a;
    r.top2 = b;
    r.top1_logit = logits[a];
    r.top2_logit = logits[b];
    r.margin = logits[a] - logits[b];
    r.epsilon = epsilon;
    r.evidence = evidence;

    if (evidence == Evidence::ExactFallback) {
        r.commit = true;
    } else if (evidence == Evidence::CertifiedBound) {
        r.commit = r.margin > 2.0f * epsilon;
    } else {
        r.commit = false;
    }
    return r;
}

void DynamicProbe::observe(const float* approx,
                           const float* exact,
                           std::uint32_t count) {
    if (!approx || !exact || count < 2)
        throw std::invalid_argument("decoda: invalid probe logits");
    for (std::uint32_t i = 0; i < count; ++i) {
        if (!std::isfinite(approx[i]) || !std::isfinite(exact[i]))
            throw std::invalid_argument("decoda: probe logits must be finite");
    }
    const auto aa = topTwo(approx, count).first;
    const auto ee = topTwo(exact, count).first;
    ++samples_;
    if (aa == ee) ++matches_;
    for (std::uint32_t i = 0; i < count; ++i)
        max_error_ = std::max(max_error_,
                              std::fabs(static_cast<double>(approx[i]) - exact[i]));
}

ProbeStats DynamicProbe::stats(double z) const {
    ProbeStats s;
    s.samples = samples_;
    s.top1_matches = matches_;
    s.top1_mismatches = samples_ - matches_;
    s.empirical_match_rate = samples_ ? static_cast<double>(matches_) / samples_ : 0.0;
    s.max_observed_logit_error = max_error_;
    if (!samples_) {
        s.mismatch_upper_bound = 1.0;
        return s;
    }
    if (!(z > 0.0) || !std::isfinite(z)) z = 3.2905267314919255;
    const double n = static_cast<double>(samples_);
    const double phat = static_cast<double>(s.top1_mismatches) / n;
    const double z2 = z * z;
    const double denom = 1.0 + z2 / n;
    const double center = (phat + z2 / (2.0 * n)) / denom;
    const double radius = z * std::sqrt((phat * (1.0 - phat) / n) +
                                        (z2 / (4.0 * n * n))) / denom;
    s.mismatch_upper_bound = std::min(1.0, center + radius);
    return s;
}

void BoundState::inject(double local_error) {
    if (!std::isfinite(local_error) || local_error < 0.0) {
        complete = false;
        epsilon = std::numeric_limits<double>::infinity();
        return;
    }
    epsilon += local_error;
    if (!std::isfinite(epsilon)) {
        complete = false;
        epsilon = std::numeric_limits<double>::infinity();
    }
}

void BoundState::propagate(double L, double local_error) {
    if (!complete || !std::isfinite(L) || L < 0.0 ||
        !std::isfinite(local_error) || local_error < 0.0) {
        complete = false;
        epsilon = std::numeric_limits<double>::infinity();
        return;
    }
    epsilon = L * epsilon + local_error;
    if (!std::isfinite(epsilon)) {
        complete = false;
        epsilon = std::numeric_limits<double>::infinity();
    }
}

std::vector<std::uint8_t> Tensor::serialize(std::string* error) const {
    if (!valid()) {
        if (error) *error = "invalid tensor";
        return {};
    }
    std::ostringstream f(std::ios::binary | std::ios::out);
    f.write(kMagic.data(), static_cast<std::streamsize>(kMagic.size()));
    const std::uint32_t exact_flag = hasExactTail() ? 1u : 0u;
    if (!writePod(f, kVersion) ||
        !writePod(f, rows_) ||
        !writePod(f, cols_) ||
        !writePod(f, block_size_) ||
        !writePod(f, residual_bits_) ||
        !writePod(f, exact_flag) ||
        !writePod(f, source_fnv1a64_) ||
        !writeVector(f, alpha_) ||
        !writeVector(f, trits5_) ||
        !writeVector(f, outlier_row_ptr_) ||
        !writeVector(f, outlier_col_) ||
        !writeVector(f, outlier_value_) ||
        !writeVector(f, residual_scale_) ||
        !writeVector(f, residual_sign_) ||
        !writeVector(f, residual_planes_) ||
        !writeVector(f, exact_source_) ||
        !writeVector(f, row_error_base_) ||
        !writeVector(f, row_error_progressive_)) {
        if (error) *error = "serialization failure";
        return {};
    }
    const std::string bytes = f.str();
    return std::vector<std::uint8_t>(bytes.begin(), bytes.end());
}

Tensor Tensor::deserialize(const std::uint8_t* data,
                           std::size_t size,
                           std::string* error) {
    Tensor t;
    if (!data || size < kMagic.size() + sizeof(std::uint32_t)) {
        if (error) *error = "invalid input buffer";
        return t;
    }
    const std::string bytes(reinterpret_cast<const char*>(data), size);
    std::istringstream f(bytes, std::ios::binary | std::ios::in);
    std::array<char, 8> magic{};
    f.read(magic.data(), static_cast<std::streamsize>(magic.size()));
    std::uint32_t version = 0, exact_flag = 0;
    if (!f || magic != kMagic ||
        !readPod(f, version) || version != kVersion ||
        !readPod(f, t.rows_) ||
        !readPod(f, t.cols_) ||
        !readPod(f, t.block_size_) ||
        !readPod(f, t.residual_bits_) ||
        !readPod(f, exact_flag) ||
        exact_flag > 1u ||
        !readPod(f, t.source_fnv1a64_)) {
        if (error) *error = "invalid header";
        return Tensor{};
    }

    const std::uint64_t n = static_cast<std::uint64_t>(t.rows_) * t.cols_;
    if (!t.rows_ || !t.cols_ || !t.block_size_ ||
        !t.residual_bits_ || t.residual_bits_ > kMaxResidualBits ||
        n > (1ull << 36)) {
        if (error) *error = "invalid dimensions";
        return Tensor{};
    }

    const std::uint64_t vec_cap = std::max<std::uint64_t>(n * 4ull + 1024ull, 4096ull);
    if (!readVector(f, t.alpha_, vec_cap) ||
        !readVector(f, t.trits5_, vec_cap) ||
        !readVector(f, t.outlier_row_ptr_, vec_cap) ||
        !readVector(f, t.outlier_col_, vec_cap) ||
        !readVector(f, t.outlier_value_, vec_cap) ||
        !readVector(f, t.residual_scale_, vec_cap) ||
        !readVector(f, t.residual_sign_, vec_cap) ||
        !readVector(f, t.residual_planes_, vec_cap * t.residual_bits_) ||
        !readVector(f, t.exact_source_, exact_flag ? vec_cap : 0ull) ||
        !readVector(f, t.row_error_base_, vec_cap) ||
        !readVector(f, t.row_error_progressive_, vec_cap * (t.residual_bits_ + 1ull))) {
        if (error) *error = "corrupt/truncated payload";
        return Tensor{};
    }

    // No hidden/trailing extension bytes are accepted in v1. This makes archive
    // slicing deterministic and turns accidental concatenation into a hard fail.
    if (f.peek() != std::char_traits<char>::eof()) {
        if (error) *error = "trailing payload bytes";
        return Tensor{};
    }
    if (!t.valid()) {
        if (error) *error = "payload invariant failure";
        return Tensor{};
    }
    return t;
}

bool Tensor::save(const std::string& path, std::string* error) const {
    const auto bytes = serialize(error);
    if (bytes.empty()) return false;
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) {
        if (error) *error = "cannot open output";
        return false;
    }
    f.write(reinterpret_cast<const char*>(bytes.data()),
            static_cast<std::streamsize>(bytes.size()));
    if (!f) {
        if (error) *error = "write failure";
        return false;
    }
    return true;
}

Tensor Tensor::load(const std::string& path, std::string* error) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        if (error) *error = "cannot open input";
        return {};
    }
    const std::streamoff end = f.tellg();
    if (end <= 0 || static_cast<std::uint64_t>(end) > (1ull << 40)) {
        if (error) *error = "invalid file size";
        return {};
    }
    f.seekg(0, std::ios::beg);
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(end));
    f.read(reinterpret_cast<char*>(bytes.data()), end);
    if (!f) {
        if (error) *error = "read failure";
        return {};
    }
    return deserialize(bytes.data(), bytes.size(), error);
}

} // namespace decoda
