#pragma once
#include <atomic>
#include <cstdint>
#include <mutex>

namespace Deep2 { namespace Submit {

// Only an actual Vulkan idle result authorizes child-object teardown.
// A timeout, allocation error or other unknown result is NOT device loss.
inline bool MayTeardownAfterIdle(int result) noexcept {
    return result == 0 || result == -4;
}

// One synchronous submission at a time. H56/H57: Acquire/Complete/Drain are
// serialized by an internal mutex so that ticket validation, the active-state
// transition and resource ownership form ONE coherent transaction. A boolean
// CAS alone would be vulnerable to an acquisition ABA race (a new Acquire
// changing epoch_ between ticket validation and the claim). The mutex binds
// acquisition identity, ownership state and resource ownership atomically.
// Active() remains a lock-free read for cheap staging/command rejection.
//
// Ownership state machine (RAWRXD_GPU_OWNERSHIP_001):
//
//   AVAILABLE --Acquire()--> ACQUIRED --MarkSubmitted()--> SUBMITTED
//     ^                                                      |
//     |                                                      v Complete(VK_SUCCESS)
//     |                                                    AVAILABLE (resources released)
//     |                                                      |
//     +---------- DrainQuarantined() / cleanup teardown -----+
//                                                      Complete(VK_TIMEOUT / DEVICE_LOST)
//                                                           |
//                                                           v
//                                                     QUARANTINED (resources retained,
//                                                           reuse blocked, awaits
//                                                           controlled teardown)
//
template<class Handles>
class OneShotOwner {
public:
    bool Active() const noexcept { return active_.load(std::memory_order_acquire); }
    bool Quarantined() const noexcept { return quarantined_.load(std::memory_order_acquire); }

    // Returns a per-acquisition ticket (>0) or 0 on failure (already active
    // or quarantined — quarantine blocks reuse until controlled teardown).
    uint64_t Acquire(const Handles& handles, uint64_t generation) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (blocked_.load(std::memory_order_acquire)) return 0;
        if (active_.load(std::memory_order_relaxed)) return 0;
        if (quarantined_.load(std::memory_order_relaxed)) return 0;
        // H53: ticket overflow -> fail closed (never reuse ticket 0).
        if (nextEpoch_ == UINT64_MAX) return 0;
        handles_ = handles;
        generation_ = generation;
        epoch_ = ++nextEpoch_;   // unique per acquisition (S9.02)
        submitted_ = false;      // H47-C: not yet submitted to the queue
        quarantined_ = false;
        active_.store(true, std::memory_order_release);
        return epoch_;
    }

    // H47: close/open submission admission atomically with registration.
    // cleanup() calls SetBlocked(true) before destroying resources; initialize()
    // calls SetBlocked(false) after a fresh device is ready.
    void SetBlocked(bool b) noexcept { blocked_.store(b, std::memory_order_release); }
    bool IsBlocked() const noexcept { return blocked_.load(std::memory_order_acquire); }

    // The caller supplies the exact result of the current submission's wait
    // AND the ticket returned by Acquire(). Under the mutex, the ticket check
    // and the ownership transfer are atomic with respect to Acquire (H56/H57).
    //
    // RAWRXD_GPU_OWNERSHIP_001: state machine semantics:
    //   VK_SUCCESS      -> release handles, return slot to AVAILABLE, return true
    //   VK_TIMEOUT      -> quarantine: retain handles, block reuse, return false
    //   VK_ERROR_DEVICE_LOST -> quarantine: retain handles, block reuse, return false
    //
    // A timed-out submission does NOT mean GPU execution has terminated. The
    // command buffer may still be executing. Resources are retained until
    // completion is established or controlled device teardown permits release.
    template<class Release>
    bool Complete(int result, uint64_t ticket, Release&& release) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!active_.load(std::memory_order_relaxed) || ticket != epoch_)
            return false;   // stale/wrong ticket

        if (result == 0) {
            // VK_SUCCESS: GPU work completed. Release resources and reopen slot.
            release(handles_);
            handles_ = {};
            active_.store(false, std::memory_order_release);
            quarantined_.store(false, std::memory_order_release);
            return true;
        }

        // VK_TIMEOUT or VK_ERROR_DEVICE_LOST: quarantine. Retain handles so
        // they are not recycled while the GPU may still reference them. Block
        // reuse until controlled teardown (DrainQuarantined) releases them.
        quarantined_.store(true, std::memory_order_release);
        return false;
    }

    // Mark the active acquisition as submitted to the GPU queue. H47-C: cleanup
    // must distinguish an acquired-but-not-yet-submitted operation (whose
    // handles are about to be used) from a submitted one. Drain refuses to
    // reclaim an unsubmitted acquisition so resources are never freed between
    // Acquire() and vkQueueSubmit().
    void MarkSubmitted() noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        submitted_ = true;
    }

    // Teardown of the owning device. Takes the ticket captured BEFORE the idle
    // wait (H38/H39). H47-C: refuses to drain an acquisition that has not been
    // submitted to the queue (its handles are still about to be used).
    template<class Release>
    bool Drain(int idle, uint64_t ticket, Release&& release) {
        if (!MayTeardownAfterIdle(idle)) return false;
        std::lock_guard<std::mutex> lock(mutex_);
        if (!active_.load(std::memory_order_relaxed) || ticket != epoch_)
            return false;   // stale ticket -> refuse
        if (!submitted_) return false;   // H47-C: acquired but not submitted
        release(handles_);
        handles_ = {};
        active_.store(false, std::memory_order_release);
        quarantined_.store(false, std::memory_order_release);
        return true;
    }

    // Release quarantined resources during controlled device teardown. Called
    // only after vkDeviceWaitIdle has returned (device is idle or terminally
    // lost), so it is safe to release handles that the GPU may have been
    // referencing. Returns true if quarantined resources were released.
    template<class Release>
    bool DrainQuarantined(Release&& release) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!active_.load(std::memory_order_relaxed) || !quarantined_.load(std::memory_order_relaxed))
            return false;
        release(handles_);
        handles_ = {};
        active_.store(false, std::memory_order_release);
        quarantined_.store(false, std::memory_order_release);
        return true;
    }

    // The current acquisition's ticket (0 if none). Capture BEFORE a device-idle
    // wait so a subsequent Drain() can detect a new acquisition (H39).
    uint64_t CurrentTicket() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return epoch_;
    }

private:
    mutable std::mutex mutex_;   // serializes Acquire/Complete/Drain (H56/H57)
    Handles  handles_{};
    uint64_t generation_ = 0;
    uint64_t epoch_ = 0;        // current acquisition's ticket
    uint64_t nextEpoch_ = 0;    // monotonic ticket source
    std::atomic<bool> active_{false};
    std::atomic<bool> quarantined_{false};   // RAWRXD_GPU_OWNERSHIP_001
    std::atomic<bool> blocked_{false};   // H47: admission closed during cleanup
    bool submitted_ = false;             // H47-C: guarded by mutex_
};

} } // namespace Deep2::Submit
