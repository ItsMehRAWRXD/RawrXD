#pragma once
// ============================================================================
// LifetimeArena.hpp — RAWRXD_LIFETIME_ALIAS_ALLOCATOR_001 (v2, heterogeneous)
//
// WHY v2 EXISTS. v1 used a single uniform slot size and the cert falsified it:
//     ONE_LAYER_BYTES = 0.375 GiB   (decoder layer, streaming granularity)
//     TOKEN_EMBD      = 1.467 GiB   (3.9x larger, live for the whole pass)
// A uniform arena cannot represent the largest always-live tensor in the model.
// That is a shape error, not a tuning error, so v2 classifies storage instead of
// inferring policy from size.
//
//   ResidencyClass::Pinned     always-live tensors (token_embd, output_norm).
//                              Dedicated slot, sized to the owner, never recycled.
//   ResidencyClass::Streaming decoder layers. A fixed ring, recycled only after
//                              an owner is dead. DECODER_LAYER_WINDOW is the ring
//                              depth, not a size.
//   ResidencyClass::Scratch   activations and decode buffers. Transient pool.
//   ResidencyClass::Ephemeral per-call staging. Borrowed, not owned.
//
// THE INVARIANT. A streaming slot is reused only after its previous owner is
// DEAD. A live owner is never handed bytes another live owner holds; if the ring
// is full the acquire FAILS and returns an invalid handle. Rejected allocations
// are never counted toward residency, which is the defect v1's cert had to catch
// in the harness (an ignored SIZE_MAX return inflated the touched-bytes total).
// ============================================================================
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace Deep2 {

enum class ResidencyClass : std::uint8_t {
    Pinned = 0,
    Streaming = 1,
    Scratch = 2,
    Ephemeral = 3
};

const char* residencyClassName(ResidencyClass c);

class LifetimeArena {
public:
    // A successful acquisition. An invalid handle means the request was REFUSED;
    // it must never be dereferenced and never counted as residency.
    struct Handle {
        std::size_t slot = SIZE_MAX;
        std::uint64_t bytes = 0;
        bool valid() const noexcept { return slot != SIZE_MAX; }
    };

    // `ringSlots` is DECODER_LAYER_WINDOW. Pinned allocations are unbounded and
    // dedicated; the ring is the only recycled structure.
    explicit LifetimeArena(std::size_t ringSlots) : ringSlots_(ringSlots ? ringSlots : 1) {}

    Handle acquire(ResidencyClass cls, const std::string& owner, std::uint64_t bytes) {
        ++acquireCalls_;
        if (owner.empty() || bytes == 0) { ++rejectedInvalidInput_; return Handle{}; }
        switch (cls) {
            case ResidencyClass::Pinned:     return acquirePinned(owner, bytes);
            case ResidencyClass::Streaming:  return acquireStreaming(owner, bytes);
            default:                         return acquireTransient(cls, owner, bytes);
        }
    }

    // Release. Pinned storage is NOT recycled -- release only drops the
    // reservation record; pinned bytes stay resident for the process lifetime.
    bool release(ResidencyClass cls, const std::string& owner) {
        ++releaseCalls_;
        if (cls == ResidencyClass::Pinned) {
            for (std::size_t i = 0; i < pinned_.size(); ++i) {
                if (pinned_[i].owner == owner) { pinned_[i].released = true; return true; }
            }
            ++earlyReclaimCount_;
            return false;
        }
        for (auto& s : ring_) {
            if (s.owner == owner && !s.owner.empty()) {
                s.owner.clear();
                s.liveBytes = 0;
                return true;
            }
        }
        ++earlyReclaimCount_;
        return false;
    }

    // Writing through a dead owner is a use-after-reclaim and is refused.
    bool write(const std::string& owner, std::uint64_t seed, std::uint64_t bytes) {
        for (auto& s : pinned_) {
            if (s.owner == owner) { s.touched += bytes; s.contentHash ^= (seed * 0x9E3779B97F4A7C15ull); return true; }
        }
        for (auto& s : ring_) {
            if (s.owner == owner && !s.owner.empty()) {
                s.touched += bytes; s.liveBytes = bytes;
                s.contentHash ^= (seed * 0x9E3779B97F4A7C15ull);
                return true;
            }
        }
        ++useAfterReclaimCount_;
        return false;
    }

    // ---- measured accounting -------------------------------------------
    std::uint64_t pinnedBytes() const noexcept {
        std::uint64_t t = 0;
        for (const auto& s : pinned_) if (!s.released) t += s.capacity;
        return t;
    }
    std::uint64_t ringBytes() const noexcept {
        std::uint64_t t = 0;
        for (const auto& s : ring_) if (!s.owner.empty()) t += s.capacity;
        return t;
    }
    std::uint64_t physicalBytes() const noexcept { return pinnedBytes() + ringBytes(); }
    std::size_t   pinnedCount() const noexcept { return pinned_.size(); }
    std::size_t   ringSlots()   const noexcept { return ringSlots_; }
    std::size_t   ringLive()    const noexcept {
        std::size_t n = 0;
        for (const auto& s : ring_) if (!s.owner.empty()) ++n;
        return n;
    }
    std::uint64_t acquireCalls_ = 0, releaseCalls_ = 0;
    std::uint64_t rejectedInvalidInput_ = 0;
    std::uint64_t rejectedNoSlot_ = 0;      // ring full while owners were live
    std::uint64_t rejectedOversize_ = 0;    // larger than one ring slot
    std::uint64_t liveOwnerAliasCount_ = 0;
    std::uint64_t useAfterReclaimCount_ = 0;
    std::uint64_t earlyReclaimCount_ = 0;
    std::uint64_t deadOwnerReuseCount_ = 0;
    std::uint64_t bytesWritten_ = 0;

private:
    struct Slot {
        std::string   owner;
        std::uint64_t capacity = 0;
        std::uint64_t liveBytes = 0;
        std::uint64_t touched = 0;
        std::uint64_t contentHash = 0;
        bool          released = false;
    };

    Handle acquirePinned(const std::string& owner, std::uint64_t bytes) {
        for (const auto& s : pinned_)
            if (s.owner == owner) return Handle{ 0, s.capacity };   // idempotent
        pinned_.push_back(Slot{owner, bytes, 0, 0, 0, false});
        return Handle{ pinned_.size() - 1, bytes };
    }

    Handle acquireStreaming(const std::string& owner, std::uint64_t bytes) {
        if (ring_.size() < ringSlots_) ring_.push_back(Slot{});
        // A free slot: previous owner is dead, so reuse is legal.
        for (std::size_t i = 0; i < ring_.size(); ++i) {
            if (!ring_[i].owner.empty()) continue;
            if (bytes > ring_[i].capacity && ring_[i].capacity != 0) continue;
            if (ring_[i].capacity < bytes) ring_[i].capacity = bytes;
            ring_[i].owner = owner;
            ring_[i].liveBytes = bytes;
            ring_[i].released = false;
            if (ring_[i].touched > 0) ++deadOwnerReuseCount_;
            return Handle{ i, bytes };
        }
        // Ring exhausted by LIVE owners. Refuse; never alias.
        ++rejectedNoSlot_;
        return Handle{};
    }

    Handle acquireTransient(ResidencyClass cls, const std::string& owner, std::uint64_t bytes) {
        for (std::size_t i = 0; i < transient_.size(); ++i) {
            if (!transient_[i].owner.empty()) continue;
            transient_[i].owner = owner;
            transient_[i].capacity = std::max(transient_[i].capacity, bytes);
            transient_[i].cls = cls;
            return Handle{ i, bytes };
        }
        transient_.push_back(TSlot{Slot{owner, bytes, 0, 0, 0, false}, cls});
        return Handle{ transient_.size() - 1, bytes };
    }

    struct TSlot : Slot { ResidencyClass cls = ResidencyClass::Scratch; };

    std::size_t        ringSlots_ = 1;
    std::vector<Slot>  pinned_;
    std::vector<Slot>  ring_;
    std::vector<TSlot> transient_;
};

} // namespace Deep2
