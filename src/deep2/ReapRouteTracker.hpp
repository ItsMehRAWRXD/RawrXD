#pragma once

#include <atomic>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <vector>
#include <unordered_map>
#include <cmath>

namespace Deep2 {

// Opt-in observer used only by the real CPU calibration pass. It is inert
// unless explicitly installed by the caller, so normal inference is unchanged.
class ReapRouteTracker final {
public:
    using Observer = std::function<void(std::size_t,
                                        const std::vector<float>&,
                                        const std::vector<int>&,
                                        const std::vector<float>&)>;
    using ResidualObserver = std::function<void(std::size_t, const float*, std::size_t)>;

    static ReapRouteTracker& Instance() {
        static ReapRouteTracker tracker;
        return tracker;
    }

    void Install(Observer observer) {
        std::lock_guard<std::mutex> lock(mu_);
        observer_ = std::move(observer);
    }

    void Clear() {
        std::lock_guard<std::mutex> lock(mu_);
        observer_ = {};
        residualObserver_ = {};
    }

    void InstallResidual(ResidualObserver observer) {
        std::lock_guard<std::mutex> lock(mu_);
        residualObserver_ = std::move(observer);
    }

    void Observe(std::size_t layer, const std::vector<float>& probabilities,
                 const std::vector<int>& expertIds,
                 const std::vector<float>& weights) const {
        Observer copy;
        {
            std::lock_guard<std::mutex> lock(mu_);
            copy = observer_;
        }
        if (copy) copy(layer, probabilities, expertIds, weights);
    }

    void ObserveResidual(std::size_t layer, const float * data, std::size_t width) const {
        ResidualObserver copy;
        {
            std::lock_guard<std::mutex> lock(mu_);
            copy = residualObserver_;
        }
        if (copy) copy(layer, data, width);
    }

private:
    mutable std::mutex mu_;
    Observer observer_;
    ResidualObserver residualObserver_;
};

struct ReapResidualMetric {
    uint64_t observations = 0;
    uint64_t nonfinite = 0;
    double sumSquares = 0.0;
    float min = 0.0f;
    float max = 0.0f;
};

class ReapResidualAccumulator final {
public:
    void Reset() { std::lock_guard<std::mutex> l(mu_); metrics_.clear(); }
    void Observe(std::size_t layer, const float * data, std::size_t width) {
        if (!data || width == 0) return;
        ReapResidualMetric next;
        next.min = data[0];
        next.max = data[0];
        for (std::size_t i = 0; i < width; ++i) {
            const float v = data[i];
            if (!std::isfinite(v)) { ++next.nonfinite; continue; }
            next.min = std::min(next.min, v);
            next.max = std::max(next.max, v);
            next.sumSquares += static_cast<double>(v) * static_cast<double>(v);
        }
        next.observations = width;
        std::lock_guard<std::mutex> l(mu_);
        auto & out = metrics_[layer];
        if (out.observations == 0) { out.min = next.min; out.max = next.max; }
        else { out.min = std::min(out.min, next.min); out.max = std::max(out.max, next.max); }
        out.observations += next.observations;
        out.nonfinite += next.nonfinite;
        out.sumSquares += next.sumSquares;
    }
    std::unordered_map<std::size_t, ReapResidualMetric> Snapshot() const {
        std::lock_guard<std::mutex> l(mu_); return metrics_;
    }
private:
    mutable std::mutex mu_;
    std::unordered_map<std::size_t, ReapResidualMetric> metrics_;
};

// Deterministic aggregation used by a real calibration caller.  It records
// only observations delivered by MoERouter; it never invents routes or
// changes routing decisions.  Keys are layer/expert pairs so architectures
// with different layer/expert counts remain isolated.
struct ReapExpertMetric {
    uint64_t routeCount = 0;
    double activationSum = 0.0;
    double weightSum = 0.0;
};

class ReapActivationAccumulator final {
public:
    struct PairHash { size_t operator()(const std::pair<size_t,size_t>& p) const noexcept { return p.first * 1315423911u ^ p.second; } };
    void Reset() { std::lock_guard<std::mutex> l(mu_); metrics_.clear(); tokens_ = 0; }
    void Observe(std::size_t layer, const std::vector<float>& probabilities,
                 const std::vector<int>& ids, const std::vector<float>& weights) {
        std::lock_guard<std::mutex> l(mu_);
        ++tokens_;
        for (size_t i = 0; i < ids.size() && i < weights.size(); ++i) {
            const int e = ids[i];
            if (e < 0 || !std::isfinite(weights[i])) continue;
            auto& m = metrics_[std::make_pair(layer, static_cast<size_t>(e))];
            ++m.routeCount;
            m.activationSum += std::fabs(static_cast<double>(weights[i]));
            m.weightSum += static_cast<double>(weights[i]);
        }
        (void)probabilities; // retained in the callback contract for auditing
    }
    uint64_t tokenCount() const { std::lock_guard<std::mutex> l(mu_); return tokens_; }
    std::unordered_map<std::pair<size_t,size_t>, ReapExpertMetric,
        PairHash> Snapshot() const { std::lock_guard<std::mutex> l(mu_); return metrics_; }
    // Caller has validated the complete checkpoint against source topology.
    // Replace both counters and metrics together, never replay rounded ranks.
    void Restore(std::unordered_map<std::pair<size_t,size_t>, ReapExpertMetric, PairHash> metrics,
                 uint64_t observations) {
        std::lock_guard<std::mutex> l(mu_);
        metrics_.swap(metrics);
        tokens_ = observations;
    }
private:
    mutable std::mutex mu_;
    std::unordered_map<std::pair<size_t,size_t>, ReapExpertMetric, PairHash> metrics_;
    uint64_t tokens_ = 0;
};

} // namespace Deep2
