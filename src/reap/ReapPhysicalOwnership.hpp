#pragma once

#include "ReapMemoryBudget.hpp"

#include <functional>

namespace RawrXD::Reap {

// Transactional boundary for a physical residency owner (Beaconism, Vulkan,
// or another device allocator). The shared ledger is charged before physical
// admission and is retired only after the physical owner confirms release.
class ReapPhysicalOwnership final {
public:
    using AcquireFn = std::function<bool(const ReapAllocationTicket&)>;
    using ReleaseFn = std::function<bool(const ReapAllocationTicket&)>;

    explicit ReapPhysicalOwnership(uint64_t hardLimitBytes)
        : budget_(hardLimitBytes) {}

    bool acquire(uint64_t bytes, ReapMemoryDomain domain,
                 ReapAllocationClass allocationClass,
                 const AcquireFn& physicalAcquire,
                 ReapAllocationTicket& ticket) {
        if (!budget_.reserve(bytes, domain, allocationClass, ticket)) return false;
        if (!physicalAcquire || !physicalAcquire(ticket)) {
            budget_.cancel(ticket);
            ticket = ReapAllocationTicket{};
            return false;
        }
        if (!budget_.commit(ticket)) {
            ticket = ReapAllocationTicket{};
            return false;
        }
        return true;
    }

    bool release(const ReapAllocationTicket& ticket,
                 const ReleaseFn& physicalRelease) {
        if (!physicalRelease || !physicalRelease(ticket)) return false;
        return budget_.retire(ticket);
    }

    ReapMemoryBudgetSnapshot snapshot() const noexcept { return budget_.snapshot(); }
    bool validate() const noexcept { return budget_.validate(); }

private:
    ReapMemoryBudget budget_;
};

} // namespace RawrXD::Reap
