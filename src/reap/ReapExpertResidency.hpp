// ReapExpertResidency.hpp — RAWRXD S02 (Streaming residency foundation)
// Bounded expert residency with LRU eviction and a hard byte budget. Consumes
// demand-driven acquisitions (S01); never materializes the full expert bank.
// Storage-independent; reusable by Streaming paging. No RNG.
#pragma once
#include <cstdint>
#include <list>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace RawrXD::Reap {

class ExpertResidency {
public:
    explicit ExpertResidency(uint64_t budgetBytes) : budget_(budgetBytes) {}
    // Admit an expert (key = layer<<32|expert). Evicts LRU UNPINNED experts until it
    // fits. Returns false if a single expert exceeds the budget, or the budget is
    // full of pinned/in-flight experts (fail-closed; pinned are never evicted).
    bool Admit(uint32_t layer, uint32_t expert, uint64_t bytes) {
        const uint64_t key = ((uint64_t)layer << 32) | expert;
        auto it = index_.find(key);
        if (!bytes || bytes > budget_) return false;
        if (it != index_.end()) {
            if (it->second->second != bytes) return false;
            Touch(it->second); return true;
        }
        // Preflight eviction capacity without modifying resident ownership.
        uint64_t needed = bytes > budget_ - used_ ? bytes - (budget_ - used_) : 0;
        for (auto p = lru_.rbegin(); p != lru_.rend() && needed; ++p) {
            if (pinned_.count(p->first)) continue;
            needed -= p->second >= needed ? needed : p->second;
        }
        if (needed) return false;
        // Allocate both bookkeeping nodes before evicting any existing entry.
        lru_.push_front({key, bytes});
        try {
            index_.emplace(key, lru_.begin());
        } catch (...) {
            lru_.pop_front();
            throw;
        }
        // The new node is not yet included in used_. Preflight guarantees
        // sufficient older unpinned entries, so it cannot itself be evicted.
        while (bytes > budget_ - used_) EvictOne();
        used_ += bytes;
        return true;
    }
    // Pin/unpin an expert so it cannot be evicted while in flight (ownership).
    void SetPinned(uint32_t layer, uint32_t expert, bool pinned) {
        const uint64_t key = ((uint64_t)layer << 32) | expert;
        if (pinned) pinned_.insert(key); else pinned_.erase(key);
    }
    // Fence completion: expert finished loading (kept resident; LRU touch).
    void Complete(uint32_t layer, uint32_t expert) {
        auto it = index_.find(((uint64_t)layer << 32) | expert);
        if (it != index_.end()) Touch(it->second);
    }
    // Serialized layer replacement: refuse to invalidate in-flight entries.
    bool CanInvalidateLayer(uint32_t layer) const {
        for (const auto key : pinned_)
            if (uint32_t(key >> 32) == layer) return false;
        return true;
    }
    bool InvalidateLayer(uint32_t layer) {
        if (!CanInvalidateLayer(layer)) return false;
        for (auto it = lru_.begin(); it != lru_.end();) {
            if (uint32_t(it->first >> 32) != layer) { ++it; continue; }
            used_ -= it->second;
            index_.erase(it->first);
            it = lru_.erase(it);
        }
        return true;
    }
    bool Pinned(uint32_t layer, uint32_t expert) const {
        return pinned_.count(((uint64_t)layer << 32) | expert) != 0;
    }
    bool Contains(uint32_t layer, uint32_t expert) const {
        return index_.count((uint64_t(layer) << 32) | expert) != 0;
    }
    uint64_t Used() const noexcept { return used_; }
    uint64_t Budget() const noexcept { return budget_; }
    size_t Count() const noexcept { return index_.size(); }
private:
    using E = std::pair<uint64_t,uint64_t>;
    std::list<E> lru_; std::unordered_map<uint64_t, std::list<E>::iterator> index_;
    std::unordered_set<uint64_t> pinned_;
    uint64_t budget_, used_ = 0;
    void Touch(std::list<E>::iterator it) { lru_.splice(lru_.begin(), lru_, it); }
    // Evict the least-recently-used UNPINNED expert. Returns false if none evictable.
    bool EvictOne() {
        for (auto it = lru_.rbegin(); it != lru_.rend(); ++it) {
            if (pinned_.count(it->first)) continue;
            const uint64_t k = it->first;
            used_ -= it->second;
            lru_.erase(std::next(it).base());
            index_.erase(k);
            pinned_.erase(k);
            return true;
        }
        return false;
    }
};

} // namespace RawrXD::Reap