// ============================================================================
// BeaconismResidency.h — D10-G G08/G12/G13 unified residency scheduler.
//
// Predictive block acquisition, adaptive retention, enforced RAM/VRAM memory
// budgeting with admission/eviction/backpressure, shared immutable residency
// across agents, and heterogeneous multi-GPU placement. Header-only, C++17.
// ============================================================================
#pragma once
#include <cstdint>
#include <cstring>
#include <list>
#include <iterator>
#include <mutex>
#include <unordered_map>
#include <vector>
#include <string>
#include <algorithm>

namespace Deep2 { namespace Beaconism {

// Canonical package-bound block identity (content + record index).
struct BlockId {
    uint64_t packageId = 0;
    uint64_t recordIndex = 0;
    bool operator==(const BlockId& o) const { return packageId == o.packageId && recordIndex == o.recordIndex; }
};
struct BlockIdHash {
    size_t operator()(const BlockId& b) const {
        return static_cast<size_t>(b.packageId ^ (b.recordIndex * 0x9E3779B97F4A7C15ull));
    }
};
// Move-only admission token. The scheduler validates its unique id on release,
// so a duplicate or stale release cannot consume another consumer's reference.
struct Reservation {
    BlockId id{};
    uint64_t leaseId = 0;
    int device = -2;
    Reservation() = default;
    Reservation(BlockId block, uint64_t token, int slot) noexcept
        : id(block), leaseId(token), device(slot) {}
    Reservation(const Reservation&) = delete;
    Reservation& operator=(const Reservation&) = delete;
    Reservation(Reservation&& other) noexcept
        : id(other.id), leaseId(other.leaseId), device(other.device) {
        other.invalidate();
    }
    Reservation& operator=(Reservation&& other) noexcept {
        if (this != &other) {
            id = other.id;
            leaseId = other.leaseId;
            device = other.device;
            other.invalidate();
        }
        return *this;
    }
    bool valid() const noexcept { return leaseId != 0 && device != -2; }
    void invalidate() noexcept { id = {}; leaseId = 0; device = -2; }
};

struct DeviceBudget {
    std::string name;
    size_t vramBytes = 0;     // total VRAM
    size_t vramUsed = 0;      // resident bytes
    size_t ramBytes = 0;      // host RAM budget
    size_t ramUsed = 0;
    bool quarantined = false; // independent device recovery (G13)
};

// One shared immutable resident block (refcounted across agents/consumers).
struct ResidentEntry {
    BlockId id;
    size_t bytes = 0;
    uint64_t hits = 0;        // access-frequency retention signal (G08)
    uint64_t lastTouch = 0;   // recency tie-breaker
    uint64_t refcount = 0;    // shared consumers (G11); >=1 while reserved
    bool pending = false;     // true while one or more GPU submissions reference the block
    uint64_t pendingCount = 0; // each in-flight submission owns one completion reference
    int device = -1;          // -1 = host RAM, >=0 = VRAM device index
    std::list<BlockId>::iterator lru;
};

class ResidencyScheduler {
public:
    void addDevice(const std::string& name, size_t vramBytes, size_t ramBytes) {
        std::lock_guard<std::mutex> lk(mu_);
        DeviceBudget d; d.name = name; d.vramBytes = vramBytes; d.ramBytes = ramBytes;
        devices_.push_back(d);
    }

    // G12: enforced admission. Reserve `bytes` for a block on a device (or host)
    // and RETURN A VALID RETAINED RESERVATION (refcount >= 1). The caller owns
    // that reference and must release() it (completion-driven). Returns the
    // device index (>=0) or -1 for host RAM, or -2 on admission failure.
    int admit(const BlockId& id, size_t bytes, int preferredDevice) {
        std::lock_guard<std::mutex> lk(mu_);
        return admitLocked(id, bytes, preferredDevice);
    }

    // Tokenized admission for production consumers. Each successful call owns
    // one unique lease id; releaseLease is idempotent for that exact token.
    Reservation admitLease(const BlockId& id, size_t bytes, int preferredDevice) {
        std::lock_guard<std::mutex> lk(mu_);
        const int dev = admitLocked(id, bytes, preferredDevice);
        if (dev == -2 || nextLeaseId_ == 0) {
            if (dev != -2) {
                auto it = resident_.find(id);
                if (it != resident_.end() && it->second.refcount) --it->second.refcount;
            }
            return {};
        }
        const uint64_t token = nextLeaseId_;
        nextLeaseId_ = token == UINT64_MAX ? 0 : token + 1;
        try {
            if (!activeLeases_.emplace(token, id).second) {
                auto it = resident_.find(id);
                if (it != resident_.end() && it->second.refcount) --it->second.refcount;
                return {};
            }
        } catch (...) {
            auto it = resident_.find(id);
            if (it != resident_.end() && it->second.refcount) --it->second.refcount;
            return {};
        }
        return Reservation{id, token, dev};
    }

    bool releaseLease(Reservation& reservation) {
        if (!reservation.valid()) return false;
        std::lock_guard<std::mutex> lk(mu_);
        const auto lease = activeLeases_.find(reservation.leaseId);
        if (lease == activeLeases_.end() || !(lease->second == reservation.id)) {
            reservation.invalidate();
            return false;
        }
        activeLeases_.erase(lease);
        auto it = resident_.find(reservation.id);
        if (it == resident_.end() || it->second.refcount == 0) {
            reservation.invalidate();
            return false;
        }
        --it->second.refcount;
        reservation.invalidate();
        enforceBudgetsLocked();
        return true;
    }

    size_t activeLeaseCount() const {
        std::lock_guard<std::mutex> lk(mu_);
        return activeLeases_.size();
    }

    // G11: a consumer retains the shared resident block.
    bool retain(const BlockId& id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end() || it->second.refcount == 0 ||
            it->second.refcount == UINT64_MAX)
            return false;
        if (it->second.device >= 0 &&
            (it->second.device >= static_cast<int>(devices_.size()) ||
             devices_[static_cast<size_t>(it->second.device)].quarantined))
            return false;
        ++it->second.refcount;
        touchLocked(it->second);
        return true;
    }

    // G12: mark a reservation's GPU transfer/dispatch as in flight. A pending
    // block is never reclaimed until complete() is called (completion-driven
    // reclamation), so releasing the host reference cannot free a buffer the
    // GPU is still reading.
    // Compatibility setter for a single in-flight operation. Multi-submit paths
    // must use beginPending()/complete() so each submission has its own ticket.
    bool setPending(const BlockId& id, bool p) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end()) return false;
        it->second.pendingCount = p ? 1u : 0u;
        it->second.pending = p;
        return true;
    }

    bool beginPending(const BlockId& id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end() || it->second.pendingCount == UINT64_MAX)
            return false;
        ++it->second.pendingCount;
        it->second.pending = true;
        return true;
    }

    // A completion retires exactly one submission. Other in-flight consumers
    // continue pinning the immutable block until their own completion arrives.
    void complete(const BlockId& id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end() || it->second.pendingCount == 0) return;
        --it->second.pendingCount;
        it->second.pending = it->second.pendingCount != 0;
        if (!it->second.pending) enforceBudgetsLocked();
    }

    // G11/G12: release; evict from VRAM/RAM when refcount hits 0, not pending,
    // and under pressure.
    void release(const BlockId& id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end()) return;
        if (it->second.refcount > 0) it->second.refcount--;
        enforceBudgetsLocked();
    }

    // G08: predictive prefetch — record an access and return predicted next block.
    // Predict the next record from package-local sequential access history.
    // Zero means that two increasing observations are not yet available.
    uint64_t recordAccess(const BlockId& id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto found = history_.find(id.packageId);
        if (found == history_.end()) {
            if (history_.size() >= MAX_HISTORY_PACKAGES) history_.erase(history_.begin());
            try { found = history_.emplace(id.packageId, std::list<uint64_t>{}).first; }
            catch (...) { return 0; }
        }
        auto& hist = found->second;
        hist.push_back(id.recordIndex);
        if (hist.size() > MAX_HISTORY_DEPTH) hist.pop_front();
        if (hist.size() < 2) return 0;
        auto it = hist.rbegin();
        const uint64_t latest = *it++;
        const uint64_t previous = *it;
        if (latest <= previous) return 0;
        const uint64_t stride = latest - previous;
        return latest > UINT64_MAX - stride ? 0 : latest + stride;
    }

    size_t residentBytes() const {
        std::lock_guard<std::mutex> lk(mu_);
        size_t total = 0;
        for (const auto& kv : resident_)
            total = kv.second.bytes > SIZE_MAX - total ? SIZE_MAX : total + kv.second.bytes;
        return total;
    }
    size_t residentCount() const { std::lock_guard<std::mutex> lk(mu_); return resident_.size(); }
    bool contains(const BlockId& id) const {
        std::lock_guard<std::mutex> lk(mu_);
        return resident_.find(id) != resident_.end();
    }
    size_t historyPackageCount() const {
        std::lock_guard<std::mutex> lk(mu_);
        return history_.size();
    }
    uint64_t evictions() const { std::lock_guard<std::mutex> lk(mu_); return evictions_; }
    size_t deviceCount() const { std::lock_guard<std::mutex> lk(mu_); return devices_.size(); }
    void quarantine(int dev) {
        std::lock_guard<std::mutex> lk(mu_);
        if (dev >= 0 && dev < static_cast<int>(devices_.size()))
            devices_[static_cast<size_t>(dev)].quarantined = true;
    }

private:
    int admitLocked(const BlockId& id, size_t bytes, int preferredDevice) {
        if (bytes == 0) return -2;
        auto it = resident_.find(id);
        if (it != resident_.end()) {
            const int existingDevice = it->second.device;
            if (it->second.bytes != bytes || it->second.refcount == UINT64_MAX)
                return -2;
            if (existingDevice >= 0 &&
                (existingDevice >= static_cast<int>(devices_.size()) ||
                 devices_[static_cast<size_t>(existingDevice)].quarantined))
                return -2;
            if (it->second.hits != UINT64_MAX) ++it->second.hits;
            ++it->second.refcount;
            touchLocked(it->second);
            return existingDevice;
        }
        const int dev = chooseDeviceLocked(bytes, preferredDevice);
        if (dev == -2) return -2;
        auto& slot = (dev == -1) ? hostBudget_ : devices_[static_cast<size_t>(dev)];
        try {
            lru_.push_front(id);
            try {
                ResidentEntry entry{id, bytes, 1, nextClockLocked(), 1, false, 0,
                                    dev, lru_.begin()};
                const auto inserted = resident_.emplace(id, entry);
                if (!inserted.second) {
                    lru_.pop_front();
                    return inserted.first->second.device;
                }
            } catch (...) {
                lru_.pop_front();
                return -2;
            }
        } catch (...) {
            return -2;
        }
        if (dev == -1) slot.ramUsed += bytes;
        else slot.vramUsed += bytes;
        return dev;
    }

    static constexpr size_t MAX_HISTORY_DEPTH = 16;
    static constexpr size_t MAX_HISTORY_PACKAGES = 4096;

    uint64_t nextClockLocked() noexcept {
        if (clock_ != UINT64_MAX) ++clock_;
        return clock_; // saturate rather than wrap and invert recency
    }

    void touchLocked(ResidentEntry& entry) noexcept {
        // splice reorders the existing list node without allocating; an LRU
        // touch must remain safe even when the process is under memory pressure.
        lru_.splice(lru_.begin(), lru_, entry.lru);
        entry.lru = lru_.begin();
        entry.lastTouch = nextClockLocked();
    }

    int chooseDeviceLocked(size_t bytes, int preferred) {
        auto fits = [&](int d) {
            if (d == -1)
                return hostBudget_.ramUsed <= hostBudget_.ramBytes &&
                       bytes <= hostBudget_.ramBytes - hostBudget_.ramUsed;
            if (d < 0 || d >= static_cast<int>(devices_.size())) return false;
            const DeviceBudget& b = devices_[static_cast<size_t>(d)];
            return !b.quarantined && b.vramUsed <= b.vramBytes &&
                   bytes <= b.vramBytes - b.vramUsed;
        };
        auto tryDevice = [&](int d) {
            if (fits(d)) return d;
            if (d >= 0 && d < static_cast<int>(devices_.size()) &&
                !devices_[static_cast<size_t>(d)].quarantined) {
                evictLocked(bytes, d);
                if (fits(d)) return d;
            }
            return -2;
        };
        if (preferred >= 0 && preferred < static_cast<int>(devices_.size())) {
            const int selected = tryDevice(preferred);
            if (selected != -2) return selected;
        }
        for (int d = 0; d < static_cast<int>(devices_.size()); ++d) {
            if (d == preferred) continue;
            const int selected = tryDevice(d);
            if (selected != -2) return selected;
        }
        if (fits(-1)) return -1;
        evictLocked(bytes, -1);
        return fits(-1) ? -1 : -2;
    }

    // Reclaim only from the destination whose budget is being admitted.
    void evictLocked(size_t need, int device) {
        size_t freed = 0;
        auto it = lru_.rbegin();
        while (it != lru_.rend() && freed < need) {
            auto rit = resident_.find(*it);
            if (rit == resident_.end() || rit->second.device != device ||
                rit->second.refcount != 0 || rit->second.pendingCount != 0) {
                ++it;
                continue;
            }
            const size_t bytes = rit->second.bytes;
            auto erasePosition = std::prev(it.base());
            auto nextPosition = lru_.erase(erasePosition);
            it = std::make_reverse_iterator(nextPosition);
            auto& slot = (device == -1) ? hostBudget_ : devices_[static_cast<size_t>(device)];
            if (device == -1) slot.ramUsed = bytes > slot.ramUsed ? 0 : slot.ramUsed - bytes;
            else slot.vramUsed = bytes > slot.vramUsed ? 0 : slot.vramUsed - bytes;
            freed += bytes > (need - freed) ? (need - freed) : bytes;
            resident_.erase(rit);
            if (evictions_ != UINT64_MAX) ++evictions_;
        }
    }
    void enforceBudgetsLocked() {
        for (int d = -1; d < (int)devices_.size(); ++d) {
            auto& slot = (d == -1) ? hostBudget_ : devices_[d];
            size_t used = (d == -1) ? slot.ramUsed : slot.vramUsed;
            size_t cap = (d == -1) ? slot.ramBytes : slot.vramBytes;
            while (used > cap && !lru_.empty()) {
                bool evicted = false;
                for (auto it = lru_.rbegin(); it != lru_.rend(); ++it) {
                    auto r = resident_.find(*it);
                    if (r != resident_.end() && r->second.refcount == 0 &&
                        r->second.pendingCount == 0 && r->second.device == d) {
                        used = r->second.bytes > used ? 0 : used - r->second.bytes;
                        lru_.erase(r->second.lru);
                        resident_.erase(r);
                        if (evictions_ != UINT64_MAX) ++evictions_;
                        evicted = true;
                        break;
                    }
                }
                if (!evicted) break;
            }
        }
    }
    mutable std::mutex mu_;
    std::vector<DeviceBudget> devices_;
    DeviceBudget hostBudget_{"host", 0, 0};
    std::unordered_map<BlockId, ResidentEntry, BlockIdHash> resident_;
    std::unordered_map<uint64_t, BlockId> activeLeases_;
    std::list<BlockId> lru_;
    std::unordered_map<uint64_t, std::list<uint64_t>> history_;
    uint64_t nextLeaseId_ = 1;
    uint64_t clock_ = 0;
    uint64_t evictions_ = 0;
};

}} // namespace Deep2::Beaconism