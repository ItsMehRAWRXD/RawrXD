/* MoEExpertResidencyPlace — residency-aware MoE expert order + fetch plan.
 * Router top-k IDs stay authoritative; placer reorders hits-first, DualStick
 * affinity, and classifies HIT/MISS so decode cost tracks active footprint. */
#pragma once
#include <cstdint>
#include <cstdio>

namespace Deep2 {

enum : uint32_t {
    MOE_PLACE_MAX_K = 16u,
    /* DualStick L8+/FULL depth: 512 LRU-thrashed unique (layer,expert). */
    MOE_PLACE_HOT_CAP = 2048u
};

struct MoEPlaceIn {
    int32_t expertId;
    float weight;
};

struct MoEPlaceSlot {
    int32_t expertId;
    float weight;
    uint8_t stick;   /* DualStick 0/1 */
    uint8_t hit;     /* 1 = already resident */
    uint8_t fetch;   /* 1 = needs host/GPU fetch */
    uint8_t thrash;  /* 1 = miss under tight budget */
    uint32_t residentHandle; /* DualStick bundle handle; 0 = none */
};

struct MoEPlacePlan {
    MoEPlaceSlot slots[MOE_PLACE_MAX_K];
    uint32_t count;
    uint32_t hits;
    uint32_t misses;
    uint64_t bytesFetchPlan;
};

struct MoEPlaceCounters {
    uint64_t expert_hits;
    uint64_t expert_misses;
    uint64_t bytes_fetched;
    uint64_t place_reuse;
    uint64_t place_calls;
    uint64_t thrash_flags;
};

/* Optional host/loader probe: return 1 if (layer,expert) already cached. */
typedef int (*MoEPlaceProbeFn)(void* ctx, int layer, int expert);

class MoEExpertResidencyPlace {
public:
    void Reset();
    void SetBudget(uint64_t budgetBytes, uint64_t expertBytes);
    void SetStickCount(uint32_t sticks); /* 1 or 2 */
    void SetProbe(MoEPlaceProbeFn fn, void* ctx);

    /* Build ordered exec+fetch plan. Does not change router set membership.
     * identity (S03.1): immutable, request/model-scoped transformation identity
     * (CacheIdentity). 0 = legacy/Physical domain (unchanged). Non-zero isolates
     * transformed entries so selections/checkpoints/modes/quants never alias. */
    MoEPlacePlan Place(int layer, const MoEPlaceIn* in, uint32_t n,
                       uint64_t identity = 0);

    /* After successful Acquire / GPU pin — mark resident on stick. */
    void MarkHot(int layer, int expert, uint32_t stick, uint64_t bytes,
                 uint64_t identity = 0);
    void MarkCold(int layer, int expert, uint64_t identity = 0);
    int IsHot(int layer, int expert, uint64_t identity = 0) const;
    int HotStick(int layer, int expert, uint64_t identity = 0) const;

    const MoEPlaceCounters& Counters() const { return ctr_; }
    void EmitTrace(FILE* f) const;

    /* S03.3: owned transformed-buffer residency (Virtual). Keyed by immutable
     * transformation identity; the buffer handle is caller-owned (bound at S03.6).
     * Separate byte budget + LRU + pin; never evicts pinned/in-flight. Physical
     * (identity 0) does not use this path. No second residency manager. */
    void SetTransformedBudget(uint64_t b);
    bool AcquireTransformed(uint64_t identity, uint64_t bytes, void* handle,
                            uint64_t* outGeneration);
    void ReleaseTransformed(uint64_t identity);
    void SetTransformedPinned(uint64_t identity, bool pinned);
    uint64_t TransformedBytes() const { return ownBytes_; }
    uint64_t TransformedCount() const { return ownN_; }

private:
    struct HotEnt {
        int32_t layer;
        int32_t expert;
        uint32_t stick;
        uint64_t bytes;
        uint64_t lastUse;
        uint64_t identity;   // S03.1: transformation identity (0 = legacy/Physical)
    };
    HotEnt hot_[MOE_PLACE_HOT_CAP]{};
    uint32_t hotN_ = 0;
    uint64_t clock_ = 0;
    uint64_t budget_ = 0;
    uint64_t expertBytes_ = 0;
    uint64_t hotBytes_ = 0;
    uint32_t sticks_ = 1;
    MoEPlaceProbeFn probe_ = nullptr;
    void* probeCtx_ = nullptr;
    MoEPlaceCounters ctr_{};

    int FindHot(int layer, int expert, uint64_t identity) const;
    void Touch(int idx);
    void EvictOne();

    // S03.3 owned transformed buffers (identity-keyed; handle = caller-owned).
    struct OwnedEnt {
        uint64_t identity = 0;
        uint64_t bytes = 0;
        uint64_t gen = 0;
        uint32_t pin = 0;
        uint64_t lastUse = 0;
        void* handle = nullptr;
    };
    OwnedEnt own_[MOE_PLACE_HOT_CAP]{};
    uint32_t ownN_ = 0;
    uint64_t ownClock_ = 0;
    uint64_t ownBytes_ = 0;
    uint64_t ownBudget_ = 0;
    int FindOwn(uint64_t identity) const;
    void EvictOwnOne();
};

MoEExpertResidencyPlace& MoEPlaceGlobal();

} // namespace Deep2
