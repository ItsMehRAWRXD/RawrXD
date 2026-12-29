// ============================================================================
// VAL-051.7 ΓÇö Residency/Remap Elimination + Performance Baseline Fixture
// ============================================================================
// This header adds lightweight counters to the forward path for before/after
// comparison.  It intentionally does NOT change semantics.
//
// Usage:
//   #include "ResidencyCounters.hpp"
//   ResidencyCounters::Reset();
//   ... run inference ...
//   ResidencyCounters::Print();
// ============================================================================

#ifndef RESIDENCY_COUNTERS_HPP
#define RESIDENCY_COUNTERS_HPP

#include <cstdint>
#include <cstdio>
#include <chrono>

namespace Deep2 {

struct ResidencyCounters {
    // ΓöÇΓöÇ Counters ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ
    static inline uint64_t forwardCount = 0;
    static inline uint64_t layerCount = 0;
    static inline uint64_t remapCount = 0;
    static inline uint64_t remapBytes = 0;
    static inline uint64_t weightLookupCount = 0;
    static inline uint64_t matMulCount = 0;
    static inline uint64_t batchedMatMulCount = 0;

    // ΓöÇΓöÇ Event tracking counters (real accounting, replacing empty stubs).
    static inline uint64_t acquireCount = 0;
    static inline uint64_t mapCount = 0;
    static inline uint64_t releaseCount = 0;
    static inline uint64_t releaseErrorCount = 0;
    static inline uint64_t tensorAcquireFailureCount = 0;
    static inline uint64_t mappingErrorCount = 0;
    static inline uint64_t residencyErrorCount = 0;
    static inline uint64_t staleLeaseCount = 0;

    // ΓöÇΓöÇ Timing ΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇΓöÇ
    static inline double totalForwardMs = 0.0;
    static inline double totalLayerMs = 0.0;

    // Per-phase timing accumulators (real std::chrono measurements,
    // replacing the previous no-op stubs).
    static inline double totalEmbedMs = 0.0;
    static inline double totalLogitsMs = 0.0;
    static inline double totalAttnMs = 0.0;
    static inline double totalFfnMs = 0.0;

    // Per-call scratch
    static inline std::chrono::high_resolution_clock::time_point forwardT0;
    static inline std::chrono::high_resolution_clock::time_point layerT0;
    static inline std::chrono::high_resolution_clock::time_point embedT0;
    static inline std::chrono::high_resolution_clock::time_point logitsT0;
    static inline std::chrono::high_resolution_clock::time_point attnT0;
    static inline std::chrono::high_resolution_clock::time_point ffnT0;

    static void Reset() {
        forwardCount = 0;
        layerCount = 0;
        remapCount = 0;
        remapBytes = 0;
        weightLookupCount = 0;
        matMulCount = 0;
        batchedMatMulCount = 0;
        totalForwardMs = 0.0;
        totalLayerMs = 0.0;
        totalEmbedMs = 0.0;
        totalLogitsMs = 0.0;
        totalAttnMs = 0.0;
        totalFfnMs = 0.0;
        acquireCount = 0;
        mapCount = 0;
        releaseCount = 0;
        releaseErrorCount = 0;
        tensorAcquireFailureCount = 0;
        mappingErrorCount = 0;
        residencyErrorCount = 0;
        staleLeaseCount = 0;
    }

    static void BeginForward() {
        forwardT0 = std::chrono::high_resolution_clock::now();
    }

    static void EndForward() {
        auto t1 = std::chrono::high_resolution_clock::now();
        totalForwardMs += std::chrono::duration<double, std::milli>(t1 - forwardT0).count();
        forwardCount++;
    }

    static void BeginLayer() {
        layerT0 = std::chrono::high_resolution_clock::now();
    }

    static void EndLayer() {
        auto t1 = std::chrono::high_resolution_clock::now();
        totalLayerMs += std::chrono::duration<double, std::milli>(t1 - layerT0).count();
        layerCount++;
    }

    static void OnRemap(size_t bytes) {
        remapCount++;
        remapBytes += bytes;
    }

    static void OnUnmap(size_t bytes) {
        remapBytes -= bytes;
    }

    static void OnEvict(size_t bytes) {
        remapBytes -= bytes;
    }

    static void OnAcquire(size_t bytes) {
        acquireCount++;
        (void)bytes;
    }

    static void OnMap(size_t bytes) {
        mapCount++;
        (void)bytes;
    }

    static void OnRelease(size_t bytes) {
        releaseCount++;
        (void)bytes;
    }

    static void OnReleaseError() {
        releaseErrorCount++;
    }

    static void OnTensorAcquireFailure() {
        tensorAcquireFailureCount++;
    }

    static void OnMappingError() {
        mappingErrorCount++;
    }

    static void OnResidencyError() {
        residencyErrorCount++;
    }

    static void OnStaleLease() {
        staleLeaseCount++;
    }

    static void OnWeightLookup() {
        weightLookupCount++;
    }

    static void OnMatMul() {
        matMulCount++;
    }

    static void OnBatchedMatMul() {
        batchedMatMulCount++;
    }

    // Phase profiling helpers — real per-phase std::chrono timing.
    static void BeginEmbed() {
        embedT0 = std::chrono::high_resolution_clock::now();
    }

    static void EndEmbed() {
        auto t1 = std::chrono::high_resolution_clock::now();
        totalEmbedMs += std::chrono::duration<double, std::milli>(t1 - embedT0).count();
    }

    static void BeginLogits() {
        logitsT0 = std::chrono::high_resolution_clock::now();
    }

    static void EndLogits() {
        auto t1 = std::chrono::high_resolution_clock::now();
        totalLogitsMs += std::chrono::duration<double, std::milli>(t1 - logitsT0).count();
    }

    static void BeginAttention() {
        attnT0 = std::chrono::high_resolution_clock::now();
    }

    static void EndAttention() {
        auto t1 = std::chrono::high_resolution_clock::now();
        totalAttnMs += std::chrono::duration<double, std::milli>(t1 - attnT0).count();
    }

    static void BeginFFN() {
        ffnT0 = std::chrono::high_resolution_clock::now();
    }

    static void EndFFN() {
        auto t1 = std::chrono::high_resolution_clock::now();
        totalFfnMs += std::chrono::duration<double, std::milli>(t1 - ffnT0).count();
    }

    static void RecordLayerTime(size_t layer, double ms) {
        (void)layer;
        totalLayerMs += ms;
        layerCount++;
    }

    static void Print() {
        printf("\n============================================================\n");
        printf("RESIDENCY COUNTERS\n");
        printf("============================================================\n");
        printf("forwardCount       = %llu\n", (unsigned long long)forwardCount);
        printf("layerCount         = %llu\n", (unsigned long long)layerCount);
        printf("remapCount         = %llu\n", (unsigned long long)remapCount);
        printf("remapBytes         = %llu\n", (unsigned long long)remapBytes);
        printf("weightLookupCount  = %llu\n", (unsigned long long)weightLookupCount);
        printf("matMulCount        = %llu\n", (unsigned long long)matMulCount);
        printf("batchedMatMulCount = %llu\n", (unsigned long long)batchedMatMulCount);
        printf("totalForwardMs     = %.3f\n", totalForwardMs);
        printf("totalLayerMs       = %.3f\n", totalLayerMs);
        printf("totalEmbedMs       = %.3f\n", totalEmbedMs);
        printf("totalLogitsMs      = %.3f\n", totalLogitsMs);
        printf("totalAttnMs        = %.3f\n", totalAttnMs);
        printf("totalFfnMs         = %.3f\n", totalFfnMs);
        printf("acquireCount       = %llu\n", (unsigned long long)acquireCount);
        printf("mapCount           = %llu\n", (unsigned long long)mapCount);
        printf("releaseCount       = %llu\n", (unsigned long long)releaseCount);
        printf("releaseErrorCount  = %llu\n", (unsigned long long)releaseErrorCount);
        printf("tensorAcquireFail  = %llu\n", (unsigned long long)tensorAcquireFailureCount);
        printf("mappingErrorCount  = %llu\n", (unsigned long long)mappingErrorCount);
        printf("residencyErrorCount= %llu\n", (unsigned long long)residencyErrorCount);
        printf("staleLeaseCount    = %llu\n", (unsigned long long)staleLeaseCount);
        if (forwardCount > 0) {
            printf("avgForwardMs       = %.3f\n", totalForwardMs / forwardCount);
        }
        if (layerCount > 0) {
            printf("avgLayerMs         = %.3f\n", totalLayerMs / layerCount);
        }
        printf("============================================================\n");
    }
};

} // namespace Deep2

#endif // RESIDENCY_COUNTERS_HPP
