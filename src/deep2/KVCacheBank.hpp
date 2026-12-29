#pragma once

#include "KVCache.h"
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

namespace Deep2 {

struct KVCacheSlotHandle {
    uint32_t slot = UINT32_MAX;
    uint32_t generation = 0;
    bool valid() const noexcept { return slot != UINT32_MAX && generation != 0; }
};

struct KVCacheSnapshot {
    size_t currentLength = 0;
    size_t capacity = 0;
    size_t maxSequenceLength = 0;
    size_t bytes = 0;
    bool initialized = false;
};

class KVCacheBank {
public:
    KVCacheBank(size_t slotCount, size_t byteBudget)
        : slots_(slotCount), byteBudget_(byteBudget) {}

    KVCacheSlotHandle acquire(const KVCacheConfig& config) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (shuttingDown_) return {};
        const size_t requested = config.numLayers * (config.maxSeqLen < 8 ? config.maxSeqLen : 8) *
                                 config.numHeads * config.headDim * sizeof(float) * 2;
        for (size_t i = 0; i < slots_.size(); ++i) {
            Slot& slot = slots_[i];
            if (slot.owner || requested > byteBudget_ - usedBytes_) continue;
            auto cache = std::make_unique<KVCache>();
            if (!cache->initialize(config)) continue;
            usedBytes_ += cache->memoryUsed();
            slot.owner = true;
            slot.cache = std::move(cache);
            return {static_cast<uint32_t>(i), ++slot.generation};
        }
        return {};
    }

    // Transactionally adopt an already initialized cache. The source remains
    // untouched unless every validation succeeds.
    KVCacheSlotHandle adopt(std::unique_ptr<KVCache>& source) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (shuttingDown_) return {};
        if (!source || !source->isInitialized()) return {};
        const size_t bytes = source->memoryUsed();
        if (bytes == 0 || bytes > byteBudget_ - usedBytes_) return {};
        for (size_t i = 0; i < slots_.size(); ++i) {
            Slot& slot = slots_[i];
            if (slot.owner || slot.inFlight != 0) continue;
            slot.cache = std::move(source);
            slot.owner = true;
            usedBytes_ += bytes;
            return {static_cast<uint32_t>(i), ++slot.generation};
        }
        return {};
    }

    bool reset(KVCacheSlotHandle handle) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!validLocked(handle) || slots_[handle.slot].inFlight != 0) return false;
        slots_[handle.slot].cache->reset();
        return true;
    }

    bool grow(KVCacheSlotHandle handle, size_t newMaxSequenceLength) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!validLocked(handle) || slots_[handle.slot].inFlight != 0 || newMaxSequenceLength == 0) return false;
        KVCache& cache = *slots_[handle.slot].cache;
        if (newMaxSequenceLength <= cache.capacity()) return true;
        const size_t requested = cache.numLayers() * newMaxSequenceLength * cache.headCount() *
                                 cache.headDimSize() * sizeof(float) * 2;
        const size_t oldBytes = cache.memoryUsed();
        if (requested < oldBytes || requested - oldBytes > byteBudget_ - usedBytes_) return false;
        if (!cache.grow(newMaxSequenceLength)) return false;
        usedBytes_ += cache.memoryUsed() - oldBytes;
        return true;
    }

    KVCacheSnapshot snapshot(KVCacheSlotHandle handle) const {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!validLocked(handle)) return {};
        const KVCache& cache = *slots_[handle.slot].cache;
        return {cache.currentLength(), cache.capacity(), cache.maxSeqLen(), cache.memoryUsed(), cache.isInitialized()};
    }

    bool shutdown() {
        std::lock_guard<std::mutex> lock(mutex_);
        shuttingDown_ = true;
        for (const auto& slot : slots_) if (slot.inFlight != 0) return false;
        for (auto& slot : slots_) {
            slot.cache.reset();
            slot.owner = false;
        }
        usedBytes_ = 0;
        return true;
    }

    KVCache* get(KVCacheSlotHandle handle) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!validLocked(handle)) return nullptr;
        return slots_[handle.slot].cache.get();
    }

    bool beginUse(KVCacheSlotHandle handle) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!validLocked(handle)) return false;
        ++slots_[handle.slot].inFlight;
        return true;
    }

    bool endUse(KVCacheSlotHandle handle) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!validLocked(handle) || slots_[handle.slot].inFlight == 0) return false;
        --slots_[handle.slot].inFlight;
        return true;
    }

    bool release(KVCacheSlotHandle handle) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!validLocked(handle) || slots_[handle.slot].inFlight != 0) return false;
        Slot& slot = slots_[handle.slot];
        usedBytes_ -= slot.cache ? slot.cache->memoryUsed() : 0;
        slot.cache.reset();
        slot.owner = false;
        return true;
    }

    size_t usedBytes() const { std::lock_guard<std::mutex> lock(mutex_); return usedBytes_; }
    size_t capacityBytes() const noexcept { return byteBudget_; }

private:
    struct Slot { std::unique_ptr<KVCache> cache; uint32_t generation = 0; size_t inFlight = 0; bool owner = false; };
    bool validLocked(KVCacheSlotHandle handle) const {
        return handle.valid() && handle.slot < slots_.size() && slots_[handle.slot].owner &&
               slots_[handle.slot].generation == handle.generation;
    }
    mutable std::mutex mutex_;
    std::vector<Slot> slots_;
    size_t byteBudget_ = 0;
    size_t usedBytes_ = 0;
    bool shuttingDown_ = false;
};

class ScopedKVCacheLease {
public:
    ScopedKVCacheLease() = default;
    ScopedKVCacheLease(KVCacheBank& bank, KVCacheSlotHandle handle)
        : bank_(&bank), handle_(handle), cache_(bank.beginUse(handle) ? bank.get(handle) : nullptr) {}
    ~ScopedKVCacheLease() { reset(); }
    ScopedKVCacheLease(const ScopedKVCacheLease&) = delete;
    ScopedKVCacheLease& operator=(const ScopedKVCacheLease&) = delete;
    ScopedKVCacheLease(ScopedKVCacheLease&& other) noexcept
        : bank_(other.bank_), handle_(other.handle_), cache_(other.cache_) {
        other.bank_ = nullptr; other.cache_ = nullptr;
    }
    ScopedKVCacheLease& operator=(ScopedKVCacheLease&& other) noexcept {
        if (this != &other) { reset(); bank_ = other.bank_; handle_ = other.handle_; cache_ = other.cache_; other.bank_ = nullptr; other.cache_ = nullptr; }
        return *this;
    }
    void reset() noexcept { if (bank_ && cache_) bank_->endUse(handle_); bank_ = nullptr; cache_ = nullptr; }
    KVCache* get() const noexcept { return cache_; }
    explicit operator bool() const noexcept { return cache_ != nullptr; }
    KVCacheSlotHandle handle() const noexcept { return handle_; }

private:
    KVCacheBank* bank_ = nullptr;
    KVCacheSlotHandle handle_{};
    KVCache* cache_ = nullptr;
};

} // namespace Deep2
