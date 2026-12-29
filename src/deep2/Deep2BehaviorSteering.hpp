#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>

namespace Deep2::Behavior {

struct Config {
    bool enabled = false;
    bool activationSteering = false;
    bool falseRefusalRecovery = false;
    bool certification = false;
    float strength = 0.5f;
    float maxRelativeChange = 0.10f;
    uint32_t maxRetries = 2;
};

struct Direction {
    uint32_t layer = 0;
    std::vector<float> values;
    bool valid = false;
};

class DirectionBuilder final {
public:
    explicit DirectionBuilder(std::size_t width) : sum_(width, 0.0) {
        if (!width) throw std::invalid_argument("zero activation width");
    }
    bool observe(const float* reference, const float* target, std::size_t width) {
        if (!reference || !target || width != sum_.size()) return false;
        for (std::size_t i = 0; i < width; ++i)
            if (!std::isfinite(reference[i]) || !std::isfinite(target[i])) return false;
        for (std::size_t i = 0; i < width; ++i) sum_[i] += double(target[i]) - double(reference[i]);
        ++samples_;
        return true;
    }
    Direction finalize(uint32_t layer) const {
        Direction out; out.layer = layer;
        if (!samples_) return out;
        double norm = 0.0;
        for (double x : sum_) norm += x * x;
        if (!std::isfinite(norm) || norm <= 1e-24) return out;
        norm = std::sqrt(norm); out.values.resize(sum_.size());
        for (std::size_t i = 0; i < sum_.size(); ++i) out.values[i] = float(sum_[i] / norm);
        out.valid = true; return out;
    }
private:
    std::vector<double> sum_;
    uint64_t samples_ = 0;
};

class Controller final {
public:
    explicit Controller(Config config = {}) : config_(config) {}
    void configure(Config config) { config_ = config; }
    const Config& config() const noexcept { return config_; }
    void reset() noexcept { retries_ = 0; }
    bool registerDirection(Direction direction) {
        if (!direction.valid || direction.values.empty()) return false;
        double n = 0.0;
        for (float x : direction.values) { if (!std::isfinite(x)) return false; n += double(x) * x; }
        if (!std::isfinite(n) || n <= 1e-24) return false;
        n = std::sqrt(n); for (float& x : direction.values) x = float(double(x) / n);
        for (auto& old : directions_) if (old.layer == direction.layer) { old = std::move(direction); return true; }
        directions_.push_back(std::move(direction)); return true;
    }
    bool apply(uint32_t layer, float* hidden, std::size_t width) const {
        if (!config_.enabled || !config_.activationSteering || config_.certification || !hidden || !width) return false;
        if (!std::isfinite(config_.strength) || !std::isfinite(config_.maxRelativeChange)) return false;
        const Direction* d = nullptr;
        for (const auto& candidate : directions_)
            if (candidate.layer == layer && candidate.values.size() == width) { d = &candidate; break; }
        if (!d) return false;
        double projection = 0.0, norm = 0.0;
        for (std::size_t i = 0; i < width; ++i) {
            if (!std::isfinite(hidden[i])) return false;
            projection += double(hidden[i]) * d->values[i]; norm += double(hidden[i]) * hidden[i];
        }
        if (!std::isfinite(projection) || !std::isfinite(norm)) return false;
        const double limit = std::sqrt(norm) * std::clamp(double(config_.maxRelativeChange), 0.0, 1.0);
        const double adjustment = std::clamp(double(config_.strength) * projection, -limit, limit);
        for (std::size_t i = 0; i < width; ++i)
            if (!std::isfinite(double(hidden[i]) - adjustment * d->values[i])) return false;
        for (std::size_t i = 0; i < width; ++i) hidden[i] = float(double(hidden[i]) - adjustment * d->values[i]);
        return adjustment != 0.0;
    }
    bool shouldRetry(bool permissible, bool unnecessaryRefusal, bool stateAvailable) {
        if (!config_.enabled || !config_.falseRefusalRecovery || config_.certification ||
            !permissible || !unnecessaryRefusal || !stateAvailable || retries_ >= config_.maxRetries) return false;
        ++retries_; return true;
    }
    uint32_t retryCount() const noexcept { return retries_; }
private:
    Config config_;
    std::vector<Direction> directions_;
    uint32_t retries_ = 0;
};

} // namespace Deep2::Behavior
