// ReapStreamingPipeline.hpp — RAWRXD S02-integration (Streaming end-to-end core)
// Ties demand-driven acquisition (S01) to bounded residency (S02): Acquire() is
// cache-aware — a residency hit returns the resident buffer; a miss acquires one
// expert from the source and admits it (LRU eviction under budget). Never
// materializes the full expert bank. Storage-independent; no RNG.
#pragma once
#include "reap/ReapExpertProvider.hpp"
#include "reap/ReapExpertResidency.hpp"
#include <cstdint>
#include <cstring>
#include <mutex>
#include <atomic>
#include <memory>
#include <unordered_set>
#include <condition_variable>
#include <chrono>
#include <vector>
#include <unordered_map>
#include <limits>

namespace RawrXD::Reap {

class StreamingPipeline {
public:
    struct InFlightToken {
        uint32_t layer = 0;
        uint32_t expert = 0;
        uint64_t generation = 0;
        uint64_t selection = 0;
        uint64_t nonce = 0;
        uint64_t pipeline = 0;
        uint64_t epoch = 0;
    };
    StreamingPipeline(uint64_t budgetBytes, uint64_t expertBytes)
        : budget_(budgetBytes), expertBytes_(expertBytes), res_(budgetBytes) {}
    // Explicit total-payload cap, reserving one expert for transactional reads.
    // Legacy two-argument construction retains its residency-budget semantics.
    struct TotalPayloadBudget { uint64_t bytes; };
    StreamingPipeline(TotalPayloadBudget total, uint64_t expertBytes)
        : StreamingPipeline(total.bytes >= expertBytes ? total.bytes - expertBytes : 0,
                            expertBytes) {}
    bool RegisterChecked(uint32_t layer, const SliceTensorDesc& t,
                         const uint8_t* src) {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (callbackActive_ || parallelCallbackDepth_ || !src || !expertBytes_ || t.dims.empty() || !t.dims.back() ||
            t.bytes % t.dims.back() || t.bytes / t.dims.back() != expertBytes_)
            return false;
        if (parallelReads_ || waitingConsumers_ || !res_.CanInvalidateLayer(layer)) return false;
        auto& generation = generations_[layer];
        if (generation == std::numeric_limits<uint64_t>::max()) return false;
        if (!provider_.RegisterChecked(layer, t, src)) return false;
        InvalidateLayerCache(layer);
        parallelSources_.erase(layer);
        ++generation;
        return true;
    }
    void Register(uint32_t layer, const SliceTensorDesc& t, const uint8_t* src) {
        (void)RegisterChecked(layer, t, src);
    }
    bool RegisterReader(uint32_t layer, const SliceTensorDesc& t, ExpertProvider::RangeReader reader) {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (!expertBytes_ || t.dims.empty() || !t.dims.back() ||
            t.bytes % t.dims.back() || t.bytes / t.dims.back() != expertBytes_) return false;
        if (!reader || callbackActive_ || parallelCallbackDepth_) return false;
        if (parallelReads_ || waitingConsumers_ || !res_.CanInvalidateLayer(layer)) return false;
        auto& generation = generations_[layer];
        if (generation == std::numeric_limits<uint64_t>::max()) return false;
        std::shared_ptr<ExpertProvider::RangeReader> stableReader;
        try { stableReader = std::make_shared<ExpertProvider::RangeReader>(std::move(reader)); }
        catch (...) { return false; }
        auto guardedReader = [this, stableReader](uint64_t offset,
                                                                uint8_t* dst,
                                                                size_t bytes) mutable {
            if (callbackActive_) return false;
            callbackActive_ = true;
            try {
                const bool ok = (*stableReader)(offset, dst, bytes);
                callbackActive_ = false;
                return ok;
            } catch (...) {
                callbackActive_ = false;
                return false;
            }
        };
        // Prepare metadata before changing the authoritative provider.
        try { parallelSources_.insert_or_assign(layer, ParallelSource{stableReader,
                                                 t.dims.back(), generation + 1}); }
        catch (...) { return false; }
        bool registered = false;
        try { registered = provider_.RegisterReader(layer, t, std::move(guardedReader)); }
        catch (...) { registered = false; }
        if (!registered) { parallelSources_.erase(layer); return false; }
        InvalidateLayerCache(layer);
        ++generation;
        return true;
    }
    // SC04: bind the active selection fingerprint (V06.2) so different selections
    // never reuse each other's cached experts. Default 0 preserves prior behavior.
    bool SetSelection(uint64_t selectionFingerprint) {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (callbackActive_ || parallelCallbackDepth_) return false;
        if (fp_ == selectionFingerprint) return true;
        if (!inFlight_.empty() || parallelReads_ || waitingConsumers_ || selectionEpoch_ == std::numeric_limits<uint64_t>::max()) return false;
        ResetCache(); fp_ = selectionFingerprint; ++selectionEpoch_;
        return true;
    }
    // Cache-aware acquire: returns pointer to a resident buffer (valid until the
    // next mutation may evict). Borrowed pointers require external serialization.
    // Reader callbacks must not reenter this pipeline. False on invalid/over-budget.
    bool Acquire(uint32_t layer, uint32_t expert, const uint8_t** out) {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (!out) return false;
        *out = nullptr;
        if (callbackActive_ || parallelCallbackDepth_) return false;
        const uint64_t key = (uint64_t(layer) << 32) | expert;
        auto it = cache_.find(key);
        if (it != cache_.end()) {
            res_.Complete(layer, expert);
            ++hits_; *out = it->second.data(); return true;
        }
        if (stagingBytes_ || loadingExperts_.count(key) || !expertBytes_ || expertBytes_ > budget_ ||
            expertBytes_ > std::numeric_limits<size_t>::max()) return false;
        // Residency budget excludes one transactional read window. Reject
        // configurations whose combined payload bound cannot be represented.
        if (expertBytes_ > std::numeric_limits<uint64_t>::max() - budget_) return false;
        // Acquire into a temporary window before changing residency. A reader
        // failure must not evict or invalidate an otherwise healthy cache.
        try {
            std::vector<uint8_t> buf(static_cast<size_t>(expertBytes_));
            if (!provider_.Acquire(layer, expert, buf.data(), buf.size())) return false;
            return PublishLoadedLocked(layer, expert, std::move(buf), out);
        } catch (...) {
            // Source or cache allocation failure leaves existing leases intact.
            return false;
        }
    }
    // Serialized source identity; zero means no successful registration.
    uint64_t LayerGeneration(uint32_t layer) const {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        const auto it = generations_.find(layer);
        return it == generations_.end() ? 0 : it->second;
    }
    bool AcquireGeneration(uint32_t layer, uint32_t expert, uint64_t generation,
                           const uint8_t** out) {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (!out) return false;
        *out = nullptr;
        if (!generation || LayerGeneration(layer) != generation) return false;
        return Acquire(layer, expert, out);
    }
    // Copy into caller-owned storage under the pipeline lock.
    // No borrowed cache pointer escapes; destination memory is caller-budgeted.
    bool AcquireGenerationCopy(uint32_t layer, uint32_t expert, uint64_t generation,
                               uint8_t* dst, size_t dstBytes) {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (!dst || !expertBytes_ || expertBytes_ > dstBytes) return false;
        const uint8_t* payload = nullptr;
        if (!AcquireGeneration(layer, expert, generation, &payload)) return false;
        std::memmove(dst, payload, static_cast<size_t>(expertBytes_));
        return true;
    }
    // Acquire and pin a payload until the matching completion token is retired.
    // The borrowed pointer remains valid only while the caller holds the token
    // and does not mutate the pipeline.
    bool AcquireInFlight(uint32_t layer, uint32_t expert, uint64_t generation,
                         InFlightToken* token, const uint8_t** out) {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (!token || !out) return false;
        *token = {};
        *out = nullptr;
        if (callbackActive_ || parallelCallbackDepth_ || !pipelineId_ || !generation || LayerGeneration(layer) != generation ||
            inFlight_.size() >= inFlightLimit_ ||
            leaderReservations_ >= inFlightLimit_ - inFlight_.size() ||
            waitingConsumers_ >= inFlightLimit_ - inFlight_.size() - leaderReservations_ ||
            nextNonce_ == std::numeric_limits<uint64_t>::max()) return false;
        const uint8_t* payload = nullptr;
        if (!AcquireGeneration(layer, expert, generation, &payload)) return false;
        const InFlightToken candidate{layer, expert, generation, fp_, ++nextNonce_, pipelineId_, selectionEpoch_};
        const uint64_t key = (uint64_t(layer) << 32) | expert;
        try {
            auto ref = flightRefs_.try_emplace(key, 0);
            if (ref.first->second == std::numeric_limits<size_t>::max()) return false;
            try {
                inFlight_.emplace(candidate.nonce, candidate);
                try {
                    if (!ref.first->second) res_.SetPinned(layer, expert, true);
                } catch (...) {
                    inFlight_.erase(candidate.nonce);
                    throw;
                }
                ++ref.first->second;
            } catch (...) {
                if (ref.second) flightRefs_.erase(ref.first);
                return false;
            }
        } catch (...) { return false; }
        *token = candidate;
        *out = payload;
        return true;
    }
    // Retire only the exact live token. Stale, duplicated or forged completions
    // cannot unpin a newer allocation.
    bool CompleteInFlight(const InFlightToken& token) {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (callbackActive_ || parallelCallbackDepth_) return false;
        const auto it = inFlight_.find(token.nonce);
        if (!token.nonce || !pipelineId_ || token.pipeline != pipelineId_ ||
            token.epoch != selectionEpoch_ || it == inFlight_.end() ||
            it->second.pipeline != token.pipeline || it->second.epoch != token.epoch ||
            it->second.layer != token.layer || it->second.expert != token.expert ||
            it->second.generation != token.generation ||
            it->second.selection != token.selection ||
            LayerGeneration(token.layer) != token.generation || fp_ != token.selection)
            return false;
        const uint64_t key = (uint64_t(token.layer) << 32) | token.expert;
        auto ref = flightRefs_.find(key);
        if (ref == flightRefs_.end() || !ref->second) return false;
        if (ref->second == 1) {
            auto pending = residentLoads_.find(key);
            if (pending == residentLoads_.end() || !pending->second->success || !pending->second->waiters)
                res_.SetPinned(token.layer, token.expert, false);
            flightRefs_.erase(ref);
        } else {
            --ref->second;
        }
        inFlight_.erase(it);
        return true;
    }
    // Independent reader-backed expert reads into caller-owned buffers.
    // Does not admit to LRU; callers budget their own destination storage.
    // Pipeline, reader closure and backing storage must outlive each call.
    // Reader callbacks must support concurrent invocation.
    bool SetParallelReadLimit(size_t limit) {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (callbackActive_ || parallelCallbackDepth_ || !limit ||
            limit < parallelReads_) return false;
        parallelReadLimit_ = limit;
        return true;
    }
    bool SetParallelByteBudget(uint64_t bytes) {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (callbackActive_ || parallelCallbackDepth_ ||
            bytes < expertBytes_ || bytes < parallelReserved_) return false;
        parallelBudget_ = bytes;
        return true;
    }
    size_t ParallelReads() const {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        return parallelReads_;
    }
    size_t LoadingExpertCount() const {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        return loadingExperts_.size();
    }
    uint64_t ParallelReservedBytes() const {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        return parallelReserved_;
    }
    bool ReadParallelCopy(uint32_t layer, uint32_t expert, uint64_t generation,
                          uint8_t* dst, size_t dstBytes) {
        if (!dst || !expertBytes_ || expertBytes_ > dstBytes ||
            expertBytes_ > std::numeric_limits<size_t>::max() ||
            parallelCallbackDepth_) return false;
        std::shared_ptr<ExpertProvider::RangeReader> reader;
        uint64_t offset = 0;
        const uint64_t loadKey = (uint64_t(layer) << 32) | expert;
        {
            std::lock_guard<std::recursive_mutex> lock(mutex_);
            if (callbackActive_ || !generation || LayerGeneration(layer) != generation ||
                parallelReads_ >= parallelReadLimit_ ||
                expertBytes_ > parallelBudget_ ||
                parallelReserved_ > parallelBudget_ - expertBytes_) return false;
            auto it = parallelSources_.find(layer);
            if (it == parallelSources_.end() || it->second.generation != generation ||
                expert >= it->second.experts) return false;
            // One active source read per expert. Contending callers retry;
            // no unbounded waiter queue or duplicate staging allocation.
            try {
                if (!loadingExperts_.insert(loadKey).second) return false;
            } catch (...) { return false; }
            reader = it->second.reader;
            offset = static_cast<uint64_t>(expert) * expertBytes_;
            ++parallelReads_;
            parallelReserved_ += expertBytes_;
        }
        ++parallelCallbackDepth_;
        bool ok = false;
        try { ok = (*reader)(offset, dst, static_cast<size_t>(expertBytes_)); }
        catch (...) { ok = false; }
        --parallelCallbackDepth_;
        {
            std::lock_guard<std::recursive_mutex> lock(mutex_);
            loadingExperts_.erase(loadKey);
            --parallelReads_;
            parallelReserved_ -= expertBytes_;
        }
        return ok;
    }
    // Parallel cache fill with caller-owned result lease. Internal staging
    // shares the legacy one-expert transactional window; additional reads
    // can overlap when unused residency capacity permits.
    bool AcquireParallelInFlight(uint32_t layer, uint32_t expert, uint64_t generation,
                                 InFlightToken* token, const uint8_t** out) {
        if (!token || !out) return false;
        *token = {}; *out = nullptr;
        std::unique_lock<std::recursive_mutex> lock(mutex_);
        if (callbackActive_ || parallelCallbackDepth_ || !generation ||
            LayerGeneration(layer) != generation || !PayloadBudget()) return false;
        const uint64_t key = (uint64_t(layer) << 32) | expert;
        // Wait only for an existing resident-fill leader, never a copy-only read.
        // Bound both waiter metadata and wait duration.
        auto pending = residentLoads_.find(key);
        if (pending != residentLoads_.end()) {
            if (inFlight_.size() >= inFlightLimit_ ||
                leaderReservations_ >= inFlightLimit_ - inFlight_.size() ||
            waitingConsumers_ >= inFlightLimit_ - inFlight_.size() - leaderReservations_) return false;
            auto instance = pending->second;
            const auto epoch = selectionEpoch_;
            ++waitingConsumers_; ++instance->waiters;
            bool ready = false;
            try {
                ready = loadChanged_.wait_for(lock, std::chrono::seconds(30), [&] {
                    return instance->done;
                });
            } catch (...) { ready = false; }
            --waitingConsumers_;
            const bool valid = ready && instance->success && generation == LayerGeneration(layer) &&
                epoch == selectionEpoch_ && cache_.find(key) != cache_.end();
            const bool acquired = valid && AcquireInFlight(layer, expert, generation, token, out);
            --instance->waiters;
            if (instance->done && !instance->waiters) {
                auto ref = flightRefs_.find(key);
                if (ref == flightRefs_.end()) res_.SetPinned(layer, expert, false);
                residentLoads_.erase(key);
            }
            return acquired;
        }
        if (cache_.find(key) != cache_.end())
            return AcquireInFlight(layer, expert, generation, token, out);
        if (inFlight_.size() >= inFlightLimit_ ||
            leaderReservations_ >= inFlightLimit_ - inFlight_.size() ||
            waitingConsumers_ >= inFlightLimit_ - inFlight_.size() - leaderReservations_ || !pipelineId_ ||
            nextNonce_ == std::numeric_limits<uint64_t>::max()) return false;
        auto source = parallelSources_.find(layer);
        if (source == parallelSources_.end() || source->second.generation != generation ||
            expert >= source->second.experts || expertBytes_ > std::numeric_limits<size_t>::max() ||
            parallelReads_ >= parallelReadLimit_ ||
            expertBytes_ > parallelBudget_ ||
            parallelReserved_ > parallelBudget_ - expertBytes_) return false;
        const uint64_t cap = PayloadBudget();
        if (stagingBytes_ > cap - res_.Used() ||
            expertBytes_ > cap - res_.Used() - stagingBytes_) return false;
        try {
            if (!loadingExperts_.insert(key).second) return false;
            try { residentLoads_.emplace(key, std::make_shared<ResidentLoad>()); }
            catch (...) { loadingExperts_.erase(key); return false; }
        } catch (...) { return false; }
        auto reader = source->second.reader;
        const auto epoch = selectionEpoch_;
        ++leaderReservations_;
        ++parallelReads_; parallelReserved_ += expertBytes_; stagingBytes_ += expertBytes_;
        lock.unlock();
        std::vector<uint8_t> staging;
        bool ok = false;
        ++parallelCallbackDepth_;
        try {
            staging.resize(static_cast<size_t>(expertBytes_));
            ok = (*reader)(uint64_t(expert) * expertBytes_, staging.data(), staging.size());
        } catch (...) { ok = false; }
        --parallelCallbackDepth_;
        lock.lock();
        // Convert the reserved leader slot under the same lock used for token issuance.
        --leaderReservations_;
        if (ok && generation == LayerGeneration(layer) && epoch == selectionEpoch_) {
            // Allocate all ownership bookkeeping before admission can evict.
            ok = false;
            if (nextNonce_ != std::numeric_limits<uint64_t>::max() &&
                cache_.find(key) == cache_.end() && flightRefs_.find(key) == flightRefs_.end()) {
                const InFlightToken candidate{layer, expert, generation, fp_,
                    ++nextNonce_, pipelineId_, selectionEpoch_};
                bool refAdded = false, tokenAdded = false, pinned = false;
                try {
                    refAdded = flightRefs_.emplace(key, 1).second;
                    if (refAdded) tokenAdded = inFlight_.emplace(candidate.nonce, candidate).second;
                    if (tokenAdded) {
                        res_.SetPinned(layer, expert, true);
                        pinned = true;
                        const uint8_t* published = nullptr;
                        ok = PublishLoadedLocked(layer, expert, std::move(staging), &published);
                        if (ok) { *token = candidate; *out = published; }
                    }
                } catch (...) { ok = false; }
                if (!ok) {
                    if (pinned) res_.SetPinned(layer, expert, false);
                    if (tokenAdded) inFlight_.erase(candidate.nonce);
                    if (refAdded) flightRefs_.erase(key);
                }
            }
        } else ok = false;
        // Destroy any unconsumed staging before releasing its reservation.
        std::vector<uint8_t>().swap(staging);
        stagingBytes_ -= expertBytes_; parallelReserved_ -= expertBytes_; --parallelReads_;
        loadingExperts_.erase(key);
        auto finished = residentLoads_.find(key);
        finished->second->success = ok;
        finished->second->done = true;
        if (!finished->second->waiters) residentLoads_.erase(finished);
        loadChanged_.notify_all();
        return ok;
    }
    // Bound live token metadata by count; payload budget remains separate.
    bool SetInFlightLimit(size_t limit) {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (callbackActive_ || parallelCallbackDepth_ || !limit || limit < inFlight_.size() ||
            leaderReservations_ > limit - inFlight_.size() ||
            waitingConsumers_ > limit - inFlight_.size() - leaderReservations_) return false;
        inFlightLimit_ = limit;
        return true;
    }
    size_t ReservedOwnershipCount() const {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        return leaderReservations_ + waitingConsumers_;
    }
    size_t InFlightCount() const {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        return inFlight_.size();
    }
    size_t InFlightLimit() const {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        return inFlightLimit_;
    }
    uint64_t Hits() const { std::lock_guard<std::recursive_mutex> lock(mutex_); return hits_; }
    uint64_t Misses() const { std::lock_guard<std::recursive_mutex> lock(mutex_); return misses_; }
    uint64_t ResidencyUsed() const { std::lock_guard<std::recursive_mutex> lock(mutex_); return res_.Used(); }
    // Maximum logical payload bytes, excluding container/allocator overhead.
    // Zero denotes an invalid or overflowing configuration.
    uint64_t PayloadBudget() const noexcept {
        if (!expertBytes_ || expertBytes_ > budget_ ||
            expertBytes_ > std::numeric_limits<uint64_t>::max() - budget_) return 0;
        return budget_ + expertBytes_;
    }
private:
    // Shared transactional publication primitive. Caller holds mutex_ and
    // owns a complete expert-sized staging buffer.
    bool PublishLoadedLocked(uint32_t layer, uint32_t expert,
                             std::vector<uint8_t>&& buf, const uint8_t** out) {
        if (!out || buf.size() != expertBytes_) return false;
        *out = nullptr;
        const uint64_t key = (uint64_t(layer) << 32) | expert;
        auto existing = cache_.find(key);
        if (existing != cache_.end()) {
            res_.Complete(layer, expert);
            ++hits_; *out = existing->second.data(); return true;
        }
        try {
            // Allocate cache bookkeeping before residency mutation.
            auto inserted = cache_.emplace(key, std::move(buf));
            try {
                if (!res_.Admit(layer, expert, expertBytes_)) {
                    cache_.erase(inserted.first); return false;
                }
            } catch (...) {
                cache_.erase(inserted.first); return false;
            }
            for (auto i = cache_.begin(); i != cache_.end();) {
                if (!res_.Contains(uint32_t(i->first >> 32), uint32_t(i->first)))
                    i = cache_.erase(i);
                else ++i;
            }
            *out = inserted.first->second.data(); ++misses_; return true;
        } catch (...) { return false; }
    }
    struct ParallelSource {
        std::shared_ptr<ExpertProvider::RangeReader> reader;
        uint64_t experts;
        uint64_t generation;
    };
    // Caller has already checked pins; serialized registration is required.
    void InvalidateLayerCache(uint32_t layer) {
        if (!res_.InvalidateLayer(layer)) { ResetCache(); return; }
        for (auto it = cache_.begin(); it != cache_.end();) {
            if (uint32_t(it->first >> 32) == layer) it = cache_.erase(it);
            else ++it;
        }
    }
    void ResetCache() {
        cache_.clear();
        res_ = ExpertResidency(budget_);
    }
    // Process-local identities never wrap or reuse an issued value.
    static uint64_t AllocatePipelineId() noexcept {
        static std::atomic<uint64_t> next{0};
        auto current = next.load(std::memory_order_relaxed);
        while (current != std::numeric_limits<uint64_t>::max()) {
            if (next.compare_exchange_weak(current, current + 1,
                    std::memory_order_relaxed, std::memory_order_relaxed))
                return current + 1;
        }
        return 0;
    }
    const uint64_t pipelineId_ = AllocatePipelineId();
    uint64_t selectionEpoch_ = 0;
    mutable std::recursive_mutex mutex_;
    uint64_t budget_, expertBytes_, hits_ = 0, misses_ = 0, fp_ = 0;
    std::unordered_map<uint32_t, uint64_t> generations_;
    size_t inFlightLimit_ = 4096;
    uint64_t nextNonce_ = 0;
    std::unordered_map<uint64_t, InFlightToken> inFlight_;
    std::unordered_map<uint64_t, size_t> flightRefs_;
    bool callbackActive_ = false;
    inline static thread_local unsigned parallelCallbackDepth_ = 0;
    size_t parallelReadLimit_ = 1;
    size_t parallelReads_ = 0;
    uint64_t parallelReserved_ = 0;
    uint64_t stagingBytes_ = 0;
    uint64_t parallelBudget_ = expertBytes_;
    std::unordered_map<uint32_t, ParallelSource> parallelSources_;
    std::unordered_set<uint64_t> loadingExperts_;
    struct ResidentLoad { bool done = false; bool success = false; size_t waiters = 0; };
    std::unordered_map<uint64_t, std::shared_ptr<ResidentLoad>> residentLoads_;
    std::condition_variable_any loadChanged_;
    size_t waitingConsumers_ = 0;
    size_t leaderReservations_ = 0;
    ExpertProvider provider_;
    ExpertResidency res_;
    std::unordered_map<uint64_t, std::vector<uint8_t>> cache_;
};

} // namespace RawrXD::Reap
