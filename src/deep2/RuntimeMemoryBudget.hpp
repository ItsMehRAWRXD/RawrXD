#pragma once

#include <cstdint>
#include <cstdlib>
#include <cerrno>
#include <limits>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace Deep2 {
inline uint64_t configuredRuntimeMemoryBudgetBytes() noexcept {
    const char* raw = std::getenv("RAWRXD_RUNTIME_BUDGET_BYTES");
    if (!raw || !*raw) return 0;
    errno = 0;
    char* end = nullptr;
    const unsigned long long value = std::strtoull(raw, &end, 10);
    if (errno == ERANGE || end == raw || *end != '\0' || value == 0 ||
        value > (std::numeric_limits<uint64_t>::max)()) return 0;
    return static_cast<uint64_t>(value);
}

inline uint64_t applyRuntimeMemoryBudget(uint64_t requested) noexcept {
    const uint64_t ceiling = configuredRuntimeMemoryBudgetBytes();
    if (!ceiling) return requested;
    if (!requested) return ceiling;
    return requested < ceiling ? requested : ceiling;
}

// One process-wide physical charge ledger shared by package scratch and
// memory-mapped tensor residency. A zero limit means legacy unlimited mode;
// when configured, every charge is admitted or rejected atomically.
class ReapMemoryBudget final {
public:
    struct ChargeBucket { uint64_t bytes = 0; uint64_t count = 0; };
    static ReapMemoryBudget& instance() noexcept {
        static ReapMemoryBudget budget;
        return budget;
    }

    bool reserve(uint64_t bytes) noexcept {
        if (!bytes) return false;
        std::lock_guard<std::mutex> lock(mu_);
        const uint64_t limit = configuredRuntimeMemoryBudgetBytes();
        if (limit && (used_ > limit || bytes > limit - used_)) {
            ++rejections_;
            return false;
        }
        if (bytes > (std::numeric_limits<uint64_t>::max)() - used_) {
            ++rejections_;
            return false;
        }
        used_ += bytes;
        ++charges_[bytes];
        if (used_ > peak_) peak_ = used_;
        return true;
    }

    bool release(uint64_t bytes) noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        if (bytes > used_) return false;
        used_ -= bytes;
        auto it = charges_.find(bytes);
        if (it != charges_.end()) {
            if (it->second > 1) --it->second;
            else charges_.erase(it);
        }
        return true;
    }

    uint64_t used() const noexcept { std::lock_guard<std::mutex> lock(mu_); return used_; }
    uint64_t peak() const noexcept { std::lock_guard<std::mutex> lock(mu_); return peak_; }
    uint64_t rejections() const noexcept { std::lock_guard<std::mutex> lock(mu_); return rejections_; }
    std::vector<ChargeBucket> outstandingBuckets() const {
        std::lock_guard<std::mutex> lock(mu_);
        std::vector<ChargeBucket> out;
        for (const auto& entry : charges_) out.push_back({entry.first, entry.second});
        return out;
    }

private:
    mutable std::mutex mu_;
    uint64_t used_ = 0;
    uint64_t peak_ = 0;
    uint64_t rejections_ = 0;
    std::unordered_map<uint64_t, uint64_t> charges_;
};
} // namespace Deep2
