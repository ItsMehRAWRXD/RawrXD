// AdaptiveThroughputLock.hpp — RAWRXD_ADAPTIVE_THROUGHPUT_LOCK_001
//
// Universal, hardware-adaptive throughput model. No fixed GPU count, bandwidth
// ceiling, VRAM capacity or throughput target: the caller supplies an editable
// per-GPU list (name, peak GB/s, VRAM GB); the model combines them, applies
// utilization/overlap, and reverse-engineers the batch required for ANY target.
//
// AGGREGATE is the sum across devices (single card ~600 GB/s cannot meet a
// 1000 GB/s lock). An override (RAWRXD_AGGREGATE_BANDWIDTH_GBPS) lets you feed
// any aggregate and try it. Modeled results are NOT measured hardware results.
#pragma once
#include <algorithm>
#include <string>
#include <vector>
#include <cstdlib>
#include <cmath>
#include <cstdint>
#include <chrono>
#include <mutex>
#include <vector>

namespace rawrxd {
namespace adaptive {

struct GpuBw {
    std::string name;
    double peakGbps = 0.0; // per-device theoretical memory bandwidth
    double vramGB   = 0.0; // per-device VRAM capacity
};

struct NitroBurstRequest {
    uint32_t activeStreams = 0;
    double requestedPerStreamTps = 0.0;
    double spareThroughputTps = 0.0;
    double tokenBudget = 0.0;
};

struct NitroBurstGrant {
    double requestedTps = 0.0;
    double grantedTps = 0.0;
    double durationSeconds = 0.0;
};

struct SharingCalibration {
    double rawEfficiency = 0.0;
    double boundedEfficiency = 0.0;
    double measuredBatchDurationMs = 0.0;
    double measuredSingleDurationMs = 0.0;
    double measuredSpeedup = 0.0;
    uint32_t sequenceCount = 0;
    bool comparable = false;
};

struct CalibrationStatistics {
    double medianMs = 0.0;
    double varianceMs2 = 0.0;
    double confidence = 0.0;
    size_t samples = 0;
    bool sufficient = false;
};

inline CalibrationStatistics SummarizeDurations(std::vector<double> durations,
                                                size_t minimumSamples = 3) {
    CalibrationStatistics result{};
    durations.erase(std::remove_if(durations.begin(), durations.end(),
                                   [](double value) { return value <= 0.0; }),
                     durations.end());
    result.samples = durations.size();
    if (durations.empty()) return result;
    std::sort(durations.begin(), durations.end());
    result.medianMs = durations[durations.size() / 2];
    double mean = 0.0;
    for (double value : durations) mean += value;
    mean /= static_cast<double>(durations.size());
    for (double value : durations) {
        const double delta = value - mean;
        result.varianceMs2 += delta * delta;
    }
    result.varianceMs2 /= static_cast<double>(durations.size());
    result.confidence = 1.0 / (1.0 + std::sqrt(result.varianceMs2) / result.medianMs);
    result.sufficient = result.samples >= minimumSamples;
    return result;
}

enum class GearDecision { Hold, ShiftUp, ShiftDown };

inline GearDecision SelectGear(double currentTps, double candidateTps,
                               double currentLatencyMs, double latencyBudgetMs,
                               double candidateConfidence, double minimumConfidence,
                               double hysteresisFraction = 0.05) {
    if (currentTps <= 0.0 || candidateTps <= 0.0 || candidateConfidence < minimumConfidence)
        return GearDecision::Hold;
    if (latencyBudgetMs > 0.0 && currentLatencyMs > latencyBudgetMs && candidateTps < currentTps)
        return GearDecision::ShiftDown;
    const double delta = (candidateTps - currentTps) / currentTps;
    if (delta > hysteresisFraction) return GearDecision::ShiftUp;
    if (delta < -hysteresisFraction) return GearDecision::ShiftDown;
    return GearDecision::Hold;
}

inline SharingCalibration CalibrateSharing(uint32_t sequences, double singleStepMs,
                                           double batchStepMs) {
    SharingCalibration result{};
    result.sequenceCount = sequences;
    result.measuredSingleDurationMs = singleStepMs;
    result.measuredBatchDurationMs = batchStepMs;
    result.comparable = sequences > 0 && singleStepMs > 0.0 && batchStepMs > 0.0;
    if (!result.comparable) return result;
    result.measuredSpeedup = singleStepMs / batchStepMs;
    if (sequences == 1) return result;
    const double n = static_cast<double>(sequences);
    result.rawEfficiency = (n - batchStepMs / singleStepMs) / (n - 1.0);
    result.boundedEfficiency = std::max(0.0, std::min(1.0, result.rawEfficiency));
    return result;
}

inline double EffectiveSharingEfficiency(uint32_t sequences, double singleStepMs,
                                         double batchStepMs) {
    return CalibrateSharing(sequences, singleStepMs, batchStepMs).boundedEfficiency;
}

class NitroReservationLedger {
public:
    using ReservationId = uint64_t;
    enum class State { Active, Cancelled, Completed, Expired };
    struct Reservation { ReservationId id; double capacity; double consumed; State state; };

    explicit NitroReservationLedger(std::chrono::milliseconds freshness)
        : freshness_(freshness) {}

    bool UpdateTelemetry(double available, std::chrono::steady_clock::time_point now =
                             std::chrono::steady_clock::now()) {
        std::lock_guard<std::mutex> lock(mutex_);
        available_ = available > 0.0 ? available : 0.0;
        telemetryAt_ = now;
        telemetryValid_ = true;
        ReapExpired(now);
        while (ReservedCapacityLocked() > available_) {
            for (auto it = reservations_.rbegin(); it != reservations_.rend(); ++it) {
                if (it->state == State::Active) { it->state = State::Expired; break; }
            }
        }
        return true;
    }

    ReservationId Reserve(double capacity, std::chrono::steady_clock::time_point now =
                              std::chrono::steady_clock::now()) {
        std::lock_guard<std::mutex> lock(mutex_);
        ReapExpired(now);
        if (!telemetryValid_ || now < telemetryAt_ || now - telemetryAt_ > freshness_ || capacity <= 0.0 ||
            ReservedCapacityLocked() + capacity > available_) return 0;
        const ReservationId id = nextId_++;
        reservations_.push_back({id, capacity, 0.0, State::Active});
        return id;
    }

    bool Consume(ReservationId id, double tokens) {
        std::lock_guard<std::mutex> lock(mutex_);
        Reservation* reservation = Find(id);
        if (!reservation || reservation->state != State::Active || tokens < 0.0) return false;
        reservation->consumed += tokens;
        return true;
    }

    bool Release(ReservationId id, State terminal = State::Completed) {
        std::lock_guard<std::mutex> lock(mutex_);
        Reservation* reservation = Find(id);
        if (!reservation || reservation->state != State::Active ||
            (terminal != State::Cancelled && terminal != State::Completed)) return false;
        reservation->state = terminal;
        return true;
    }

    double ReservedCapacity(std::chrono::steady_clock::time_point now =
                                std::chrono::steady_clock::now()) {
        std::lock_guard<std::mutex> lock(mutex_);
        ReapExpired(now);
        return ReservedCapacityLocked();
    }

private:
    Reservation* Find(ReservationId id) {
        for (auto& reservation : reservations_) if (reservation.id == id) return &reservation;
        return nullptr;
    }
    double ReservedCapacityLocked() const {
        double total = 0.0;
        for (const auto& reservation : reservations_)
            if (reservation.state == State::Active) total += reservation.capacity;
        return total;
    }
    void ReapExpired(std::chrono::steady_clock::time_point now) {
        if (!telemetryValid_ || now - telemetryAt_ <= freshness_) return;
        telemetryValid_ = false;
        for (auto& reservation : reservations_)
            if (reservation.state == State::Active) reservation.state = State::Expired;
    }
    std::mutex mutex_;
    std::vector<Reservation> reservations_;
    std::chrono::milliseconds freshness_;
    std::chrono::steady_clock::time_point telemetryAt_{};
    double available_ = 0.0;
    ReservationId nextId_ = 1;
    bool telemetryValid_ = false;
};

// Grant only measured spare capacity. The token budget limits how long the
// grant may run; it does not create additional compute capacity.
inline NitroBurstGrant AdmitNitroBurst(const NitroBurstRequest& request) {
    NitroBurstGrant grant{};
    if (request.activeStreams == 0 || request.requestedPerStreamTps <= 0.0 ||
        request.spareThroughputTps <= 0.0 || request.tokenBudget <= 0.0) {
        return grant;
    }

    grant.requestedTps = static_cast<double>(request.activeStreams) *
                         request.requestedPerStreamTps;
    grant.grantedTps = std::min(grant.requestedTps, request.spareThroughputTps);
    grant.durationSeconds = request.tokenBudget / grant.grantedTps;
    return grant;
}

// Sum of per-device peak bandwidth (theoretical aggregate).
inline double CombinedPeakGbps(const std::vector<GpuBw>& gpus) {
    double s = 0.0;
    for (const auto& g : gpus) s += g.peakGbps;
    return s;
}

// Reverse-engineering override (aggregate GB/s), or 0 when unset.
inline double AggregateOverrideGbps() {
#if defined(_MSC_VER)
    char* owned = nullptr;
    size_t ownedSize = 0;
    if (_dupenv_s(&owned, &ownedSize, "RAWRXD_AGGREGATE_BANDWIDTH_GBPS") != 0) {
        return 0.0;
    }
    const char* e = owned;
#else
    const char* e = std::getenv("RAWRXD_AGGREGATE_BANDWIDTH_GBPS");
#endif
    const double value = e ? std::atof(e) : 0.0;
#if defined(_MSC_VER)
    free(owned);
#endif
    return value > 0.0 ? value : 0.0;
}

// Effective aggregate = (override or combined peak) * utilization * overlap.
inline double EffectiveAggregateGbps(const std::vector<GpuBw>& gpus,
                                     double utilization = 1.0,
                                     double overlap = 1.0) {
    const double o = AggregateOverrideGbps();
    const double base = o > 0.0 ? o : CombinedPeakGbps(gpus);
    return base * utilization * overlap;
}

// Throughput model (bytes-based):
//   T = B*S / ( W/V + W(1-R)/D + overhead )
// W=active weight bytes, V=effective aggregate VRAM B/s, B=effective token
// batch, R=residency, D=storage B/s, S=speculative speedup, overhead in ms.
inline double ModeledTps(double W_bytes, double V_Bps, double batch,
                         double residency, double storage_Bps,
                         double spec, double overheadMs = 0.0) {
    if (V_Bps <= 0.0 || batch <= 0.0 || W_bytes <= 0.0) return 0.0;
    const double gpu     = W_bytes / V_Bps;
    const double storage = (storage_Bps > 0.0)
        ? W_bytes * (1.0 - residency) / storage_Bps : 0.0;
    const double denom = gpu + storage + overheadMs / 1000.0;
    if (denom <= 0.0) return 0.0;
    return (batch * spec) / denom;
}

// Minimum effective batch to reach a target TPS (ceil).
inline double MinBatchForTarget(double targetTps, double W_bytes, double V_Bps,
                                double residency = 1.0, double storage_Bps = 0.0,
                                double spec = 1.0, double overheadMs = 0.0) {
    if (V_Bps <= 0.0 || targetTps <= 0.0 || W_bytes <= 0.0) return 0.0;
    const double gpu     = W_bytes / V_Bps;
    const double storage = (storage_Bps > 0.0)
        ? W_bytes * (1.0 - residency) / storage_Bps : 0.0;
    const double denom = gpu + storage + overheadMs / 1000.0;
    if (denom <= 0.0) return 0.0;
    return std::ceil(targetTps * denom / spec);
}

} // namespace adaptive
} // namespace rawrxd
