#pragma once

#include <atomic>
#include <cstdint>
#include <limits>
#include <mutex>

namespace RawrXD::Reap {

inline constexpr uint64_t kLegacyReapBudgetBytes = 16ULL << 30;
inline constexpr uint64_t kDefaultReapRuntimeBudgetBytes = 2931315179ULL;

enum class ReapMemoryDomain : uint32_t { Host = 1, GPU = 2 };
enum class ReapAllocationClass : uint32_t { Shared = 1, Expert = 2, KV = 3,
                                               Scratch = 4, Staging = 5 };

struct ReapMemoryBudgetSnapshot {
    uint64_t hard_limit_bytes = 0;
    uint64_t host_resident_bytes = 0;
    uint64_t gpu_resident_bytes = 0;
    uint64_t pending_reservation_bytes = 0;
    uint64_t peak_committed_bytes = 0;
    uint64_t peak_admitted_bytes = 0;
    uint64_t rejected_allocations = 0;
};

struct ReapAllocationTicket {
    uint64_t allocation_id = 0;
    uint64_t charged_bytes = 0;
    ReapMemoryDomain memory_domain = ReapMemoryDomain::Host;
    ReapAllocationClass allocation_class = ReapAllocationClass::Shared;
};

enum class ReapFenceOutcome : uint32_t {
    Complete = 0,
    Timeout = 1,
    DeviceLost = 2,
    UnknownFailure = 3
};

class ReapMemoryBudget final {
public:
    explicit ReapMemoryBudget(uint64_t hard_limit_bytes) : hard_limit_(hard_limit_bytes) {}

    bool reserve(uint64_t bytes, ReapMemoryDomain domain,
                 ReapAllocationClass allocation_class,
                 ReapAllocationTicket& out) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (bytes == 0 || bytes > hard_limit_ - admitted_locked()) {
            ++rejected_allocations_;
            return false;
        }
        pending_ += bytes;
        peak_admitted_ = (std::max)(peak_admitted_, admitted_locked());
        out = {next_id_++, bytes, domain, allocation_class};
        return true;
    }

    bool commit(const ReapAllocationTicket& ticket) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!take_pending_locked(ticket)) return false;
        if (ticket.memory_domain == ReapMemoryDomain::Host) host_ += ticket.charged_bytes;
        else gpu_ += ticket.charged_bytes;
        peak_committed_ = (std::max)(peak_committed_, committed_locked());
        peak_admitted_ = (std::max)(peak_admitted_, admitted_locked());
        return true;
    }

    bool cancel(const ReapAllocationTicket& ticket) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return take_pending_locked(ticket);
    }

    bool retire(const ReapAllocationTicket& ticket) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        uint64_t& bucket = ticket.memory_domain == ReapMemoryDomain::Host ? host_ : gpu_;
        if (ticket.charged_bytes > bucket) return false;
        bucket -= ticket.charged_bytes;
        return true;
    }

    // Fence-qualified retirement is deliberately fail-closed: a successful
    // fence is only sufficient when the physical owner has already destroyed
    // the allocation. Timeout, device loss, stale tickets and duplicate
    // retirement leave the charge intact.
    bool retireAfterFence(const ReapAllocationTicket& ticket,
                          ReapFenceOutcome outcome,
                          bool physicallyDestroyed) noexcept {
        if (outcome != ReapFenceOutcome::Complete || !physicallyDestroyed)
            return false;
        return retire(ticket);
    }

    ReapMemoryBudgetSnapshot snapshot() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return {hard_limit_, host_, gpu_, pending_, peak_committed_, peak_admitted_,
                rejected_allocations_};
    }

    bool validate() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return admitted_locked() <= hard_limit_ && committed_locked() <= hard_limit_;
    }

private:
    uint64_t committed_locked() const noexcept { return host_ + gpu_; }
    uint64_t admitted_locked() const noexcept { return committed_locked() + pending_; }
    bool take_pending_locked(const ReapAllocationTicket& ticket) noexcept {
        if (ticket.allocation_id == 0 || ticket.charged_bytes > pending_) return false;
        pending_ -= ticket.charged_bytes;
        return true;
    }

    mutable std::mutex mutex_;
    const uint64_t hard_limit_;
    uint64_t host_ = 0, gpu_ = 0, pending_ = 0;
    uint64_t peak_committed_ = 0, peak_admitted_ = 0, rejected_allocations_ = 0;
    uint64_t next_id_ = 1;
};

// All production Vulkan owners in a process must charge the same aggregate
// ceiling.  This is intentionally a single shared ledger, not one budget per
// backend instance or per physical GPU.
inline ReapMemoryBudget& SharedReapMemoryBudget() noexcept {
    static ReapMemoryBudget budget(kDefaultReapRuntimeBudgetBytes);
    return budget;
}

} // namespace RawrXD::Reap
