#pragma once

#include <algorithm>
#include <cstdint>
#include <mutex>
#include <unordered_map>
#include <exception>
#include <new>

namespace RawrXD::Reap {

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
    const void* issuer = nullptr;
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

    void setAllocationFailureInjectionForTesting(uint64_t count) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        injected_insert_failures_ = count;
    }

    bool reserve(uint64_t bytes, ReapMemoryDomain domain,
                 ReapAllocationClass allocation_class,
                 ReapAllocationTicket& out) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        if (bytes == 0 || admitted_locked() > hard_limit_ ||
            bytes > hard_limit_ - admitted_locked() || next_id_ == 0) {
            ++rejected_allocations_;
            return false;
        }
        const uint64_t id = next_id_++;
        try {
            if (injected_insert_failures_ != 0) {
                --injected_insert_failures_;
                throw std::bad_alloc();
            }
            pending_tickets_.emplace(id, TicketState{bytes, domain, allocation_class});
        } catch (...) {
            ++rejected_allocations_;
            return false;
        }
        pending_ += bytes;
        peak_admitted_ = (std::max)(peak_admitted_, admitted_locked());
        out = {id, bytes, domain, allocation_class, this};
        return true;
    }

    bool commit(const ReapAllocationTicket& ticket) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = pending_tickets_.find(ticket.allocation_id);
        if (it == pending_tickets_.end() || !matches(ticket, it->second)) return false;
        try {
            committed_tickets_.emplace(ticket.allocation_id, it->second);
        } catch (...) {
            return false;
        }
        if (ticket.memory_domain == ReapMemoryDomain::Host) host_ += ticket.charged_bytes;
        else gpu_ += ticket.charged_bytes;
        pending_ -= ticket.charged_bytes;
        pending_tickets_.erase(it);
        peak_committed_ = (std::max)(peak_committed_, committed_locked());
        peak_admitted_ = (std::max)(peak_admitted_, admitted_locked());
        return true;
    }

    bool cancel(const ReapAllocationTicket& ticket) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = pending_tickets_.find(ticket.allocation_id);
        if (it == pending_tickets_.end() || !matches(ticket, it->second)) return false;
        pending_ -= ticket.charged_bytes;
        pending_tickets_.erase(it);
        return true;
    }

    bool retire(const ReapAllocationTicket& ticket) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto it = committed_tickets_.find(ticket.allocation_id);
        if (it == committed_tickets_.end() || !matches(ticket, it->second)) return false;
        uint64_t& bucket = ticket.memory_domain == ReapMemoryDomain::Host ? host_ : gpu_;
        if (ticket.charged_bytes > bucket) return false;
        bucket -= ticket.charged_bytes;
        committed_tickets_.erase(it);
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
        return {hard_limit_, host_, gpu_, pending_, peak_committed_, peak_admitted_, rejected_allocations_};
    }

    bool validate() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return admitted_locked() <= hard_limit_ && committed_locked() <= hard_limit_;
    }

private:
    uint64_t committed_locked() const noexcept { return host_ + gpu_; }
    uint64_t admitted_locked() const noexcept { return committed_locked() + pending_; }
    struct TicketState {
        uint64_t bytes;
        ReapMemoryDomain domain;
        ReapAllocationClass allocation_class;
    };
    bool matches(const ReapAllocationTicket& ticket, const TicketState& state) const noexcept {
        return ticket.issuer == this && ticket.allocation_id != 0 && ticket.charged_bytes == state.bytes &&
               ticket.memory_domain == state.domain && ticket.allocation_class == state.allocation_class;
    }

    mutable std::mutex mutex_;
    const uint64_t hard_limit_;
    uint64_t host_ = 0, gpu_ = 0, pending_ = 0;
    uint64_t peak_committed_ = 0, peak_admitted_ = 0, rejected_allocations_ = 0;
    uint64_t next_id_ = 1;
    uint64_t injected_insert_failures_ = 0;
    std::unordered_map<uint64_t, TicketState> pending_tickets_;
    std::unordered_map<uint64_t, TicketState> committed_tickets_;
};

} // namespace RawrXD::Reap
