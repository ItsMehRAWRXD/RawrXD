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
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <string>
#include <algorithm>
#include <limits>
#include <iterator>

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

// Move-only admission token (merged from codex/reap-deep2-beaconism-closure
// 5223c448/deaef81b). Each successful admitLease() owns one unique lease id
// bound to the residency generation returned by admit(); release and
// completion are authenticated by (leaseId, BlockId, generation), so a
// duplicate, stale or cross-incarnation token cannot consume another
// consumer's reference or retire another dispatch's GPU ticket.
struct Reservation {
    BlockId id{};
    uint64_t leaseId = 0;
    uint64_t generation = 0;
    int device = -2;
    Reservation() = default;
    Reservation(BlockId block, uint64_t token, uint64_t gen, int slot) noexcept
        : id(block), leaseId(token), generation(gen), device(slot) {}
    Reservation(const Reservation&) = delete;
    Reservation& operator=(const Reservation&) = delete;
    Reservation(Reservation&& other) noexcept
        : id(other.id), leaseId(other.leaseId), generation(other.generation),
          device(other.device) {
        other.invalidate();
    }
    Reservation& operator=(Reservation&& other) noexcept {
        if (this != &other) {
            id = other.id; leaseId = other.leaseId;
            generation = other.generation; device = other.device;
            other.invalidate();
        }
        return *this;
    }
    bool valid() const noexcept { return leaseId != 0 && device != -2; }
    void invalidate() noexcept { id = {}; leaseId = 0; generation = 0; device = -2; }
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
    bool pending = false;     // G12: GPU work still references this block; do
                              // not reclaim until completion (completion-driven)
    int device = -1;          // -1 = host RAM, >=0 = VRAM device index
    std::list<BlockId>::iterator lru;
    uint64_t generation = 0;
    uint64_t pendingCount = 0; // in-flight GPU submissions; pending == (pendingCount != 0)
};

class ResidencyScheduler {
    // A reservation token identifies one external allocation lifetime, not
    // a tensor BlockId. It must never be reused after release.
    struct ExternalReservation {
        int device = -1;
        size_t bytes = 0;
    };
public:
    // Budget reductions never invalidate pinned or in-flight reservations.
    bool configureHostBudget(size_t bytes) {
        std::lock_guard<std::mutex> lk(mu_);
        if(bytes<hostBudget_.ramUsed)return false;
        hostBudget_.ramBytes=bytes;return true;
    }
    bool configureDeviceBudget(int dev,size_t bytes) {
        std::lock_guard<std::mutex> lk(mu_);
        if(dev<0||static_cast<size_t>(dev)>=devices_.size()||bytes<devices_[dev].vramUsed)return false;
        devices_[dev].vramBytes=bytes;return true;
    }
    bool deviceResidentBytes(int dev,size_t& bytes) const {
        std::lock_guard<std::mutex> lk(mu_);
        if(dev<0||static_cast<size_t>(dev)>=devices_.size())return false;
        bytes=devices_[dev].vramUsed;return true;
    }
    size_t hostResidentBytes() const {
        std::lock_guard<std::mutex> lk(mu_);return hostBudget_.ramUsed;
    }
    void addDevice(const std::string& name, size_t vramBytes, size_t ramBytes) {
        std::lock_guard<std::mutex> lk(mu_);
        DeviceBudget d; d.name = name; d.vramBytes = vramBytes; d.ramBytes = ramBytes;
        devices_.push_back(d);
    }

    // Reserve VRAM owned by other runtime components (KV, decoder scratch,
    // command buffers or package caches) so tensor placement cannot ignore it.
    // This is an accounting lease, not an actual GPU allocation or GPU fence.
    // On any rejection the charge and generation remain unchanged.
    bool reserveExternalDeviceBytes(int dev, size_t bytes, uint64_t* leaseOut) {
        std::lock_guard<std::mutex> lk(mu_);
        if (leaseOut) *leaseOut = 0;
        if (!leaseOut || !bytes || dev < 0 ||
            static_cast<size_t>(dev) >= devices_.size() ||
            externalGeneration_ == (std::numeric_limits<uint64_t>::max)())
            return false;
        auto& d = devices_[static_cast<size_t>(dev)];
        if (d.quarantined || d.vramUsed > d.vramBytes ||
            bytes > d.vramBytes - d.vramUsed)
            return false;
        const uint64_t candidate = externalGeneration_ + 1;
        try {
            const auto inserted = externalReservations_.emplace(
                candidate, ExternalReservation{dev, bytes});
            if (!inserted.second) return false;
        } catch (...) {
            // Accounting allocation failed. No charge or token was published.
            return false;
        }
        // The unordered_map allocation already succeeded; this cannot wrap.
        d.vramUsed += bytes;
        externalGeneration_ = candidate;
        *leaseOut = candidate;
        return true;
    }

    // Reject duplicate or stale retirement without decrementing newer VRAM.
    // Release is permitted during quarantine so device shutdown can drain.
    bool releaseExternalDeviceBytes(uint64_t lease) {
        std::lock_guard<std::mutex> lk(mu_);
        if (!lease) return false;
        const auto it = externalReservations_.find(lease);
        if (it == externalReservations_.end()) return false;
        const auto dev = static_cast<size_t>(it->second.device);
        if (dev >= devices_.size() || devices_[dev].vramUsed < it->second.bytes)
            return false;
        devices_[dev].vramUsed -= it->second.bytes;
        externalReservations_.erase(it);
        return true;
    }

    // A zero-strength heartbeat retires idle accounting reservations only.
    // Physical buffer owners must retire their leases separately.
    bool vegetate(const BlockId& id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end()) { history_.erase(id); return true; }
        if (it->second.refcount || it->second.pending) return false;
        if (it->second.device < -1 || (it->second.device >= 0 &&
            static_cast<size_t>(it->second.device) >= devices_.size())) return false;
        auto& slot = it->second.device == -1 ? hostBudget_ : devices_[it->second.device];
        if ((it->second.device == -1 && slot.ramUsed < it->second.bytes) ||
            (it->second.device != -1 && slot.vramUsed < it->second.bytes)) return false;
        if (it->second.device == -1) slot.ramUsed -= it->second.bytes;
        else slot.vramUsed -= it->second.bytes;
        lru_.erase(it->second.lru);
        resident_.erase(it);
        history_.erase(id);
        if (evictions_ != UINT64_MAX) ++evictions_;
        return true;
    }

    // G12: enforced admission. Reserve `bytes` for a block on a device (or host)
    // and RETURN A VALID RETAINED RESERVATION (refcount >= 1). The caller owns
    // that reference and must release() it (completion-driven). Returns the
    // device index (>=0) or -1 for host RAM, or -2 on admission failure.
    int admit(const BlockId& id, size_t bytes, int preferredDevice, uint64_t* generationOut=nullptr, bool hostOnly=false, bool requireExactDevice=false) {
        std::lock_guard<std::mutex> lk(mu_);
        if(generationOut)*generationOut=0;
        // Zero is the unbound package sentinel, not a legitimate shared model identity.
        if (!bytes || !id.packageId) return -2;
        if (requireExactDevice && (hostOnly || preferredDevice < 0 ||
            static_cast<size_t>(preferredDevice) >= devices_.size())) return -2;
        auto it = resident_.find(id);
        if (it != resident_.end()) {
            if ((hostOnly&&it->second.device!=-1)||it->second.bytes != bytes || it->second.refcount == std::numeric_limits<uint64_t>::max()) return -2;
            if (requireExactDevice && it->second.device != preferredDevice) return -2;
            if (it->second.device >= 0 && devices_[it->second.device].quarantined) return -2;
            if (it->second.hits != std::numeric_limits<uint64_t>::max()) ++it->second.hits;
            if(clock_!=(std::numeric_limits<uint64_t>::max)())++clock_;
            it->second.lastTouch = clock_;
            lru_.splice(lru_.begin(), lru_, it->second.lru);
            it->second.refcount++;                 // retained reservation
            if(generationOut)*generationOut=it->second.generation;
            return it->second.device;
        }
        if (generation_ == std::numeric_limits<uint64_t>::max()) return -2;
        int dev = chooseDeviceLocked(bytes, preferredDevice, hostOnly, requireExactDevice);
        if (dev == -2) return -2;  // backpressure: no budget
        auto& slot = (dev == -1) ? hostBudget_ : devices_[dev];
        // Advance identities only after a successful allocation and map insert.
        // An allocator failure must not consume an epoch or leave a phantom LRU.
        const uint64_t nextGeneration = generation_ + 1;
        const uint64_t nextClock = clock_ == (std::numeric_limits<uint64_t>::max)()
                                 ? clock_ : clock_ + 1;
        lru_.push_front(id);
        try {
            const auto added = resident_.emplace(id, ResidentEntry{id, bytes, 1, nextClock,
                                    1, false, dev, lru_.begin(), nextGeneration});
            if (!added.second) {
                lru_.pop_front();
                return -2;
            }
        } catch (...) {
            lru_.pop_front();
            throw;
        }
        generation_ = nextGeneration;
        clock_ = nextClock;
        if (dev == -1) slot.ramUsed += bytes; else slot.vramUsed += bytes;
        if(generationOut)*generationOut=generation_;
        return dev;
    }

    // Physical device consumers can demand a specific GPU rather than
    // accepting a preference-based fallback to another GPU or host RAM.
    // This reservation alone does not prove the bytes were uploaded.
    int admitExactDevice(const BlockId& id, size_t bytes, int device,
                         uint64_t* generationOut=nullptr) {
        return admit(id, bytes, device, generationOut, false, true);
    }

    // G11: a consumer retains the shared resident block.
    bool retain(const BlockId& id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end() || it->second.refcount == 0 ||
            it->second.refcount == std::numeric_limits<uint64_t>::max()) return false;
        if (it->second.device >= 0 && devices_[it->second.device].quarantined) return false;
        it->second.refcount++;
        return true;
    }

    // Legacy entry points cannot authenticate a completion to the correct
    // residency generation. A late callback for an old incarnation could
    // clear 'pending' on a newer GPU dispatch for the SAME BlockId.
    //
    // Fail closed: callers must carry the epoch returned by admit() and use
    // setPendingGeneration()/completeGeneration(). This intentionally rejects
    // both legacy begin and legacy complete; accepting begin without a way to
    // safely complete it would strand a live GPU reservation indefinitely.
    bool setPending(const BlockId& id, bool p) {
        (void)id; (void)p;
        return false;
    }

    void complete(const BlockId& id) {
        (void)id;
        // A generation-free completion is not evidence of a retired GPU fence.
        // Do not mutate pending state, LRU, bytes, or owner lifetime.
    }

    bool setPendingGeneration(const BlockId& id, uint64_t generation) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end() || !generation || it->second.generation != generation ||
            !it->second.refcount || it->second.pending) return false;
        if (it->second.device >= 0 && devices_[it->second.device].quarantined) return false;
        it->second.pendingCount = 1;
        it->second.pending = true;
        return true;
    }

    bool completeGeneration(const BlockId& id, uint64_t generation) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end() || !generation || it->second.generation != generation ||
            !it->second.pending || !it->second.pendingCount) return false;
        // Retires exactly one submission; other in-flight tickets keep pinning.
        --it->second.pendingCount;
        it->second.pending = it->second.pendingCount != 0;
        if (!it->second.pending) enforceBudgetsLocked();
        return true;
    }

    // ---- Tokenized admission (merged from codex/reap-deep2-beaconism-closure) ----
    // Admission identical to admit(); the returned token carries the residency
    // generation so completion stays generation-authenticated (fail closed).
    Reservation admitLease(const BlockId& id, size_t bytes, int preferredDevice) {
        uint64_t gen = 0;
        const int dev = admit(id, bytes, preferredDevice, &gen);
        if (dev == -2) return {};
        std::lock_guard<std::mutex> lk(mu_);
        auto undo = [&]() {
            auto it = resident_.find(id);
            if (it != resident_.end() && it->second.generation == gen && it->second.refcount)
                --it->second.refcount;
            enforceBudgetsLocked();
        };
        auto it = resident_.find(id);
        if (!gen || nextLeaseId_ == 0 || it == resident_.end() || it->second.generation != gen) {
            undo(); return {};
        }
        const uint64_t token = nextLeaseId_;
        nextLeaseId_ = token == UINT64_MAX ? 0 : token + 1;   // never reuse a token
        try {
            if (!activeLeases_.emplace(token, LeaseRecord{id, gen, 0}).second) { undo(); return {}; }
        } catch (...) { undo(); return {}; }
        return Reservation{id, token, gen, dev};
    }

    // Releases exactly the reference owned by this token. Idempotent: the
    // token is invalidated whether or not it was still active. A token with
    // outstanding completion tickets is refused (the GPU may still read it).
    bool releaseLease(Reservation& reservation) {
        if (!reservation.valid()) return false;
        std::lock_guard<std::mutex> lk(mu_);
        const auto lease = activeLeases_.find(reservation.leaseId);
        if (lease == activeLeases_.end() || !(lease->second.id == reservation.id) ||
            lease->second.generation != reservation.generation) {
            reservation.invalidate();
            return false;
        }
        if (lease->second.pendingTickets) return false;  // keep token: fail safe
        activeLeases_.erase(lease);
        auto it = resident_.find(reservation.id);
        if (it == resident_.end() || it->second.generation != reservation.generation ||
            it->second.refcount == 0) {
            reservation.invalidate();
            return false;
        }
        --it->second.refcount;
        reservation.invalidate();
        enforceBudgetsLocked();
        return true;
    }

    // One completion ticket per GPU submission referencing the leased block.
    bool beginPending(const Reservation& reservation) {
        if (!reservation.valid()) return false;
        std::lock_guard<std::mutex> lk(mu_);
        const auto lease = activeLeases_.find(reservation.leaseId);
        if (lease == activeLeases_.end() || !(lease->second.id == reservation.id) ||
            lease->second.generation != reservation.generation ||
            lease->second.pendingTickets == UINT64_MAX) return false;
        auto it = resident_.find(reservation.id);
        if (it == resident_.end() || it->second.generation != reservation.generation ||
            !it->second.refcount || it->second.pendingCount == UINT64_MAX) return false;
        if (it->second.device >= 0 && devices_[it->second.device].quarantined) return false;
        ++lease->second.pendingTickets;
        ++it->second.pendingCount;
        it->second.pending = true;
        return true;
    }

    // Retires one ticket previously begun with this token.
    bool completePending(const Reservation& reservation) {
        if (!reservation.valid()) return false;
        std::lock_guard<std::mutex> lk(mu_);
        const auto lease = activeLeases_.find(reservation.leaseId);
        if (lease == activeLeases_.end() || !(lease->second.id == reservation.id) ||
            lease->second.generation != reservation.generation ||
            !lease->second.pendingTickets) return false;
        auto it = resident_.find(reservation.id);
        if (it == resident_.end() || it->second.generation != reservation.generation ||
            !it->second.pendingCount) return false;
        --lease->second.pendingTickets;
        --it->second.pendingCount;
        it->second.pending = it->second.pendingCount != 0;
        if (!it->second.pending) enforceBudgetsLocked();
        return true;
    }

    size_t activeLeaseCount() const {
        std::lock_guard<std::mutex> lk(mu_);
        return activeLeases_.size();
    }

    bool contains(const BlockId& id) const {
        std::lock_guard<std::mutex> lk(mu_);
        return resident_.find(id) != resident_.end();
    }
    // Number of packages with a retained package-local access trace (bounded).
    size_t historyPackageCount() const {
        std::lock_guard<std::mutex> lk(mu_);
        return packageTrace_.size();
    }

    // Temporary host reservations must not survive the decoded block's owner.
    // Perform decrement and final retirement under one lock.
    bool releaseTemporaryHost(const BlockId& id, uint64_t generation) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it=resident_.find(id);
        if(it==resident_.end()||it->second.device!=-1||!it->second.refcount||
           (!generation||generation!=it->second.generation)||it->second.pending)return false;
        auto& e=it->second;
        if(e.refcount==1){
            if(e.bytes>hostBudget_.ramUsed)return false;
            hostBudget_.ramUsed-=e.bytes;lru_.erase(e.lru);history_.erase(id);
            resident_.erase(it);if (evictions_ != UINT64_MAX) ++evictions_;
        }else --e.refcount;
        return true;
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

    // In memoryless inference, do not persist per-token speculative
    // access history across calls. Resident allocations and live leases are
    // intentionally unaffected by this metadata-only switch.
    void setMemorylessAccessTracking(bool enabled) {
        std::lock_guard<std::mutex> lk(mu_);
        memorylessAccessTracking_ = enabled;
        if (enabled) {
            history_.clear();
            packageTrace_.clear();
        }
    }

    bool memorylessAccessTracking() const {
        std::lock_guard<std::mutex> lk(mu_);
        return memorylessAccessTracking_;
    }

    size_t speculativeHistoryEntries() const {
        std::lock_guard<std::mutex> lk(mu_);
        return history_.size() + packageTrace_.size();
    }

    // G08: per-package speculative next-block prediction. The earlier
    // implementation always returned id.recordIndex (the block just read),
    // making predictive prefetch ineffective. No prediction reserves memory.
    // Zero means "no prediction"; positive strides up to 16 are bounded.
    uint64_t recordAccess(const BlockId& id) {
        // Never keep speculative model history without an immutable package key.
        if (!id.packageId) return 0;
        std::lock_guard<std::mutex> lk(mu_);
        if (memorylessAccessTracking_) return 0;
        if (history_.find(id) == history_.end() && history_.size() >= MaxHistoryEntries)
            history_.erase(history_.begin());
        auto& hist = history_[id];
        hist.push_back(id.recordIndex);
        if (hist.size() > 16) hist.pop_front();

        if (packageTrace_.find(id.packageId) == packageTrace_.end() &&
            packageTrace_.size() >= MaxHistoryEntries)
            packageTrace_.erase(packageTrace_.begin());
        auto& trace = packageTrace_[id.packageId];
        uint64_t predicted = 0;
        if (!trace.empty() && id.recordIndex > trace.back()) {
            const uint64_t stride = id.recordIndex - trace.back();
            if (stride <= 16 && id.recordIndex <= UINT64_MAX - stride)
                predicted = id.recordIndex + stride;
        }
        trace.push_back(id.recordIndex);
        if (trace.size() > 16) trace.pop_front();
        return predicted;
    }

    // Removing one package's model must also retire speculative history, not
    // allow an unrelated future session to inherit stale access transitions.
    void forgetPackagePrediction(uint64_t packageId) {
        std::lock_guard<std::mutex> lk(mu_);
        packageTrace_.erase(packageId);
        for (auto it = history_.begin(); it != history_.end(); ) {
            if (it->first.packageId == packageId) it = history_.erase(it);
            else ++it;
        }
    }

    // Query only; dormant identities need no resident entry or periodic polling.
    enum class HeartbeatState { Vegetative, Idle, Active, Quarantined };
    HeartbeatState heartbeat(const BlockId& id) const {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end()) return HeartbeatState::Vegetative;
        const auto& e = it->second;
        if (e.device >= 0 && devices_[e.device].quarantined) return HeartbeatState::Quarantined;
        return e.refcount || e.pending ? HeartbeatState::Active : HeartbeatState::Idle;
    }

    // Event-driven decay: callers supply elapsed logical epochs, not a polling thread.
    // Mandatory references and pending GPU work always override decay.
    // This retires accounting only; physical owners must first retire their buffers.
    uint64_t heartbeatStrength(const BlockId& id, uint64_t elapsedEpochs) const {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end()) return 0;
        const auto& e = it->second;
        if (e.refcount || e.pending) return std::numeric_limits<uint64_t>::max();
        return elapsedEpochs >= e.hits ? 0 : e.hits - elapsedEpochs;
    }

    // Explicit owner acknowledgement: do not retire a reservation solely on prediction.
    // Compatibility entry point intentionally fails closed: a physical-retired
    // boolean is not sufficient evidence that a delayed owner retired this epoch.
    // Call retireDecayedGeneration with the acquired generation instead.
    bool retireDecayed(const BlockId& id, uint64_t elapsedEpochs, bool physicalRetired) {
        (void)id; (void)elapsedEpochs; (void)physicalRetired;
        return false;
    }

    // A physical owner must identify the exact residency generation it retired.
    // The legacy decay method lacks this proof and must not be used by new
    // package/GPU owners: a delayed acknowledgement could target a new block.
    bool retireDecayedGeneration(const BlockId& id, uint64_t generation,
                                 uint64_t elapsedEpochs, bool physicalRetired) {
        if (!physicalRetired || generation == 0) return false;
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end()) return false;
        const auto& e = it->second;
        if (e.generation != generation || e.refcount || e.pending ||
            elapsedEpochs < e.hits) return false;
        if (e.device < -1 || (e.device >= 0 &&
            static_cast<size_t>(e.device) >= devices_.size())) return false;
        auto& slot = e.device == -1 ? hostBudget_ : devices_[e.device];
        if ((e.device == -1 && slot.ramUsed < e.bytes) ||
            (e.device != -1 && slot.vramUsed < e.bytes)) return false;
        if (e.device == -1) slot.ramUsed -= e.bytes;
        else slot.vramUsed -= e.bytes;
        lru_.erase(e.lru);
        resident_.erase(it);
        history_.erase(id);
        if (evictions_ != UINT64_MAX) ++evictions_;
        return true;
    }

    // ESP lookup is an observation, not a retained physical lease.
    // Absent identities are resolved by the existing package reader.
    struct Presence {
        bool found = false;
        bool quarantined = false;
        uint64_t generation = 0;
        int device = -2;
    };
    Presence locate(const BlockId& id) const {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end()) return {};
        const auto& e = it->second;
        // A corrupt or stale placement must never index past the device table.
        // Treat it as absent so callers cannot mistake it for valid residency.
        if (e.device < -1 ||
            (e.device >= 0 && static_cast<size_t>(e.device) >= devices_.size()))
            return {};
        return {true, e.device >= 0 && devices_[static_cast<size_t>(e.device)].quarantined,
                e.generation, e.device};
    }

    // Reject acknowledgements from a prior incarnation of the same block.
    bool retireGeneration(const BlockId& id, uint64_t generation) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end()) return false;
        const auto& e = it->second;
        if (!generation || e.generation != generation || e.refcount || e.pending)
            return false;
        if (e.device < -1 || (e.device >= 0 && static_cast<size_t>(e.device) >= devices_.size()))
            return false;
        auto& slot = e.device == -1 ? hostBudget_ : devices_[e.device];
        if ((e.device == -1 && e.bytes > slot.ramUsed) ||
            (e.device >= 0 && e.bytes > slot.vramUsed)) return false;
        if (e.device == -1) slot.ramUsed -= e.bytes;
        else slot.vramUsed -= e.bytes;
        lru_.erase(e.lru);
        resident_.erase(it);
        history_.erase(id);
        if (evictions_ != UINT64_MAX) ++evictions_;
        return true;
    }

    // Generation-qualified consumer acquisition. A presence observation alone
    // never authorizes physical access.
    bool retainGeneration(const BlockId& id, uint64_t generation) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end()) return false;
        auto& e = it->second;
        if (!generation || e.generation != generation || !e.refcount ||
            e.refcount == std::numeric_limits<uint64_t>::max()) return false;
        if (e.device >= 0 && devices_[e.device].quarantined) return false;
        ++e.refcount;
        return true;
    }

    bool releaseGeneration(const BlockId& id, uint64_t generation) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end() || !generation ||
            it->second.generation != generation || !it->second.refcount) return false;
        --it->second.refcount;
        enforceBudgetsLocked();
        return true;
    }

    // A mandatory demand can awaken an absent identity. Admission is an
    // accounting reservation, not proof that reconstruction has completed.
    enum class DemandSignal { Inverse, Predictive, Mandatory };
    enum class DemandAction { Dormant, Retain, Resolve, Backpressure, Quarantined };
    DemandAction evaluateDemand(const BlockId& id, DemandSignal signal) const {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end())
            return signal == DemandSignal::Inverse ? DemandAction::Dormant : DemandAction::Resolve;
        const auto& e = it->second;
        if (e.device >= 0 && devices_[e.device].quarantined)
            return DemandAction::Quarantined;
        if (e.refcount || e.pending || signal != DemandSignal::Inverse)
            return DemandAction::Retain;
        return DemandAction::Dormant;
    }

    // Collapse a contiguous package subtree after its physical owner has
    // acknowledged retirement. Generation checks prevent stale acknowledgements.
    struct RetiredFragment { BlockId id; uint64_t generation; };
    bool collapseRetired(const std::vector<RetiredFragment>& fragments) {
        std::lock_guard<std::mutex> lk(mu_);
        if (fragments.empty()) return false;
        std::unordered_set<BlockId, BlockIdHash> seen;
        // Verify total host and device retirement charges before mutation.
        std::vector<size_t> charges(devices_.size() + 1, 0);
        // Validate the entire batch before retiring anything. Duplicate
        // identities and inconsistent accounting are errors, not no-ops.
        for (const auto& f : fragments) {
            if (!seen.insert(f.id).second) return false;
            auto it = resident_.find(f.id);
            if (it == resident_.end() || !f.generation ||
                it->second.generation != f.generation ||
                it->second.refcount || it->second.pending) return false;
            const auto& entry = it->second;
            if (entry.device < -1 ||
                (entry.device >= 0 && static_cast<size_t>(entry.device) >= devices_.size()))
                return false;
            const auto& slot = entry.device == -1 ? hostBudget_ : devices_[entry.device];
            if (entry.bytes > (entry.device == -1 ? slot.ramUsed : slot.vramUsed))
                return false;
            const size_t idx = entry.device == -1 ? 0 : static_cast<size_t>(entry.device) + 1;
            if (entry.bytes > (std::numeric_limits<size_t>::max)() - charges[idx])
                return false;
            charges[idx] += entry.bytes;
        }
        if (charges[0] > hostBudget_.ramUsed) return false;
        for (size_t i = 0; i < devices_.size(); ++i)
            if (charges[i + 1] > devices_[i].vramUsed) return false;
        for (const auto& f : fragments) {
            auto it = resident_.find(f.id);
            // First-pass validation guarantees one live identity per fragment.
            const auto& e = it->second;
            auto& slot = e.device == -1 ? hostBudget_ : devices_[e.device];
            if (e.device == -1) slot.ramUsed -= e.bytes;
            else slot.vramUsed -= e.bytes;
            lru_.erase(e.lru);
            resident_.erase(it);
            history_.erase(f.id);
            if (evictions_ != UINT64_MAX) ++evictions_;
        }
        return true;
    }

    // Aggregate demand across consumers without allocating per-agent heartbeat
    // records. Mandatory references dominate speculative retention.
    struct Resonance {
        uint64_t consumers = 0;
        uint64_t strength = 0;
        bool pending = false;
        bool quarantined = false;
    };
    Resonance resonance(const BlockId& id, uint64_t elapsedEpochs) const {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = resident_.find(id);
        if (it == resident_.end()) return {};
        const auto& e = it->second;
        const bool q = e.device >= 0 && devices_[e.device].quarantined;
        const uint64_t strength = e.refcount || e.pending
            ? std::numeric_limits<uint64_t>::max()
            : (elapsedEpochs >= e.hits ? 0 : e.hits - elapsedEpochs);
        return {e.refcount, strength, e.pending, q};
    }

    // Observe a logical subtree by package and record interval. No dormant
    // descendants are instantiated. Only existing reservations are examined.
    struct SubtreePulse {
        size_t reservations = 0;
        size_t bytes = 0;
        bool mandatory = false;
        bool quarantined = false;
        uint64_t strength = 0;
    };
    SubtreePulse subtreePulse(uint64_t packageId, uint64_t first,
                              uint64_t count, uint64_t elapsedEpochs) const {
        std::lock_guard<std::mutex> lk(mu_);
        SubtreePulse out;
        for (const auto& kv : resident_) {
            const auto& id = kv.first;
            const auto& e = kv.second;
            if (id.packageId != packageId || id.recordIndex < first ||
                id.recordIndex - first >= count) continue;
            ++out.reservations;
            out.bytes += std::min(e.bytes, std::numeric_limits<size_t>::max() - out.bytes);
            out.mandatory = out.mandatory || e.refcount || e.pending;
            out.quarantined = out.quarantined ||
                (e.device >= 0 && devices_[e.device].quarantined);
            const auto strength = elapsedEpochs >= e.hits ? 0 : e.hits - elapsedEpochs;
            out.strength = std::max(out.strength, strength);
        }
        if (out.mandatory) out.strength = std::numeric_limits<uint64_t>::max();
        return out;
    }

    // Discover idle retirement candidates without changing physical ownership.
    // The owner must validate its own leases before acknowledging retirement.
    std::vector<RetiredFragment> retirementCandidates(uint64_t packageId,
            uint64_t first, uint64_t count, uint64_t elapsedEpochs,
            size_t limit) const {
        std::lock_guard<std::mutex> lk(mu_);
        std::vector<RetiredFragment> out;
        if (!limit || !count) return out;
        for (auto i = lru_.rbegin(); i != lru_.rend() && out.size() < limit; ++i) {
            if (i->packageId != packageId || i->recordIndex < first ||
                i->recordIndex - first >= count) continue;
            auto it = resident_.find(*i);
            if (it == resident_.end()) continue;
            const auto& e = it->second;
            if (!e.refcount && !e.pending && elapsedEpochs >= e.hits)
                out.push_back({e.id, e.generation});
        }
        return out;
    }

    struct AccountingSnapshot {
        size_t blocks = 0;
        size_t hostBytes = 0;
        std::vector<size_t> deviceBytes;
        // Included in deviceBytes; exposed separately to prevent double counting.
        std::vector<size_t> externalDeviceBytes;
        uint64_t retainedConsumers = 0;
        size_t pendingBlocks = 0;
        size_t quarantinedDevices = 0;
        bool reconciled = true;
    };

    AccountingSnapshot accountingSnapshot() const {
        std::lock_guard<std::mutex> lk(mu_);
        AccountingSnapshot out;
        out.deviceBytes.resize(devices_.size(), 0);
        out.externalDeviceBytes.resize(devices_.size(), 0);
        for (const auto& d : devices_) if (d.quarantined) ++out.quarantinedDevices;
        const auto add = [&out](size_t& dst, size_t bytes) {
            if (bytes > (std::numeric_limits<size_t>::max)() - dst) {
                out.reconciled = false;
                dst = (std::numeric_limits<size_t>::max)();
            } else dst += bytes;
        };
        for (const auto& kv : resident_) {
            const auto& e = kv.second;
            ++out.blocks;
            if (e.pending) ++out.pendingBlocks;
            const auto max = (std::numeric_limits<uint64_t>::max)();
            if (e.refcount > max - out.retainedConsumers) {
                out.retainedConsumers = max;
                out.reconciled = false;
            } else out.retainedConsumers += e.refcount;
            if (e.device == -1) add(out.hostBytes, e.bytes);
            else if (e.device >= 0 && static_cast<size_t>(e.device) < out.deviceBytes.size())
                add(out.deviceBytes[static_cast<size_t>(e.device)], e.bytes);
            else out.reconciled = false;
        }
        for (const auto& kv : externalReservations_) {
            const auto dev = kv.second.device;
            if (dev < 0 || static_cast<size_t>(dev) >= devices_.size() ||
                !kv.second.bytes) {
                out.reconciled = false;
                continue;
            }
            const auto index = static_cast<size_t>(dev);
            add(out.externalDeviceBytes[index], kv.second.bytes);
            add(out.deviceBytes[index], kv.second.bytes);
        }
        if (out.hostBytes != hostBudget_.ramUsed ||
            hostBudget_.ramUsed > hostBudget_.ramBytes) out.reconciled = false;
        for (size_t i = 0; i < devices_.size(); ++i) {
            if (out.deviceBytes[i] != devices_[i].vramUsed ||
                devices_[i].vramUsed > devices_[i].vramBytes) out.reconciled = false;
        }
        return out;
    }

    size_t residentBytes() const {
        std::lock_guard<std::mutex> lk(mu_);
        size_t b = 0;
        for (const auto& kv : resident_) b += (std::min)(kv.second.bytes, (std::numeric_limits<size_t>::max)() - b);
        return b;
    }
    // Combined accounting reservation total, including runtime-owned VRAM.
    // residentBytes() intentionally remains tensor-only for compatibility.
    // The aggregate saturates at SIZE_MAX across independent device budgets.
    size_t totalReservedBytes() const {
        std::lock_guard<std::mutex> lk(mu_);
        size_t total = hostBudget_.ramUsed;
        for (const auto& device : devices_)
            total += (std::min)(device.vramUsed, (std::numeric_limits<size_t>::max)() - total);
        return total;
    }
    uint64_t evictions() const { std::lock_guard<std::mutex> lk(mu_); return evictions_; }
    size_t deviceCount() const { std::lock_guard<std::mutex> lk(mu_); return devices_.size(); }
    void quarantine(int dev) { std::lock_guard<std::mutex> lk(mu_); if (dev >= 0 && dev < (int)devices_.size()) devices_[dev].quarantined = true; }
    // Caller must have independently restored the physical device; no live
    // or stale allocation may survive a recovery acknowledgement.
    bool recoverDrainedDevice(int dev) {
        std::lock_guard<std::mutex> lk(mu_);
        if(dev<0 || static_cast<size_t>(dev)>=devices_.size() || !devices_[dev].quarantined) return false;
        for(const auto& kv:resident_) if(kv.second.device==dev) return false;
        if(devices_[dev].vramUsed || devices_[dev].ramUsed) return false;
        devices_[dev].quarantined=false; return true;
    }

private:
    int chooseDeviceLocked(size_t bytes, int preferred, bool hostOnly=false, bool requireExactDevice=false) {
        // Prefer the requested device if it has budget and is not quarantined.
        auto fits = [&](int d) {
            if (d < 0) return hostBudget_.ramUsed <= hostBudget_.ramBytes && bytes <= hostBudget_.ramBytes - hostBudget_.ramUsed;
            const DeviceBudget& b = devices_[d];
            return !b.quarantined && b.vramUsed <= b.vramBytes && bytes <= b.vramBytes - b.vramUsed;
        };
        if (requireExactDevice && (preferred < 0 ||
            static_cast<size_t>(preferred) >= devices_.size())) return -2;
        if (requireExactDevice && fits(preferred)) return preferred;
        if (!hostOnly && !requireExactDevice) {
            if (preferred >= 0 && preferred < (int)devices_.size() && fits(preferred)) return preferred;
            for (int d = 0; d < (int)devices_.size(); ++d) if (fits(d)) return d;
        }
        if (!requireExactDevice && fits(-1)) return -1;
        auto reclaim = [&](int d) {
            auto& slot = d < 0 ? hostBudget_ : devices_[d];
            const size_t cap = d < 0 ? slot.ramBytes : slot.vramBytes;
            const size_t used = d < 0 ? slot.ramUsed : slot.vramUsed;
            if ((d >= 0 && slot.quarantined) || bytes > cap || used > cap) return false;
            const size_t need = used > cap - bytes ? used - (cap - bytes) : 0;
            size_t available = 0;
            for (const auto& kv : resident_) {
                const auto& e = kv.second;
                if (e.device == d && !e.refcount && !e.pending)
                    available += (std::min)(e.bytes, need - available);
            }
            if (available < need) return false;
            evictLocked(need, d);
            return fits(d);
        };
        if (requireExactDevice) return reclaim(preferred) ? preferred : -2;
        if (!hostOnly) {
            if (preferred >= 0 && preferred < (int)devices_.size() && reclaim(preferred)) return preferred;
            for (int d = 0; d < (int)devices_.size(); ++d) if (d != preferred && reclaim(d)) return d;
        }
        if (reclaim(-1)) return -1;
        return -2;
    }
    void evictLocked(size_t need, int device) {
        for (auto it = lru_.rbegin(); it != lru_.rend() && need > 0; ) {
            auto rit = resident_.find(*it);
            if (rit != resident_.end() && rit->second.device == device && rit->second.refcount == 0 && !rit->second.pending) {
                auto& slot = (rit->second.device == -1) ? hostBudget_ : devices_[rit->second.device];
                // Corrupted accounting must never wrap to a huge resident
                // allocation and falsely authorize the next GPU/host demand.
                if ((rit->second.device == -1 && slot.ramUsed < rit->second.bytes) ||
                    (rit->second.device != -1 && slot.vramUsed < rit->second.bytes)) {
                    ++it;
                    continue;
                }
                if (rit->second.device == -1) slot.ramUsed -= rit->second.bytes;
                else slot.vramUsed -= rit->second.bytes;
                need -= (rit->second.bytes > need) ? need : rit->second.bytes;
                auto next = lru_.erase(rit->second.lru);
                history_.erase(rit->first);
                resident_.erase(rit);
                if (evictions_ != UINT64_MAX) ++evictions_;
                it = std::make_reverse_iterator(next);
                continue;
            }
            ++it;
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
                        !r->second.pending && r->second.device == d &&
                        r->second.bytes <= used) {
                        // A corrupt ledger cannot be repaired by underflowing
                        // the apparent RAM/VRAM charge during eviction.
                        used -= r->second.bytes;
                        if (d == -1) slot.ramUsed = used; else slot.vramUsed = used;
                        lru_.erase(r->second.lru); history_.erase(r->first); resident_.erase(r); if (evictions_ != UINT64_MAX) ++evictions_; evicted = true; break;
                    }
                }
                if (!evicted) break;
            }
        }
    }
    mutable std::mutex mu_;
    std::vector<DeviceBudget> devices_;
    std::unordered_map<uint64_t, ExternalReservation> externalReservations_;
    struct LeaseRecord { BlockId id; uint64_t generation = 0; uint64_t pendingTickets = 0; };
    std::unordered_map<uint64_t, LeaseRecord> activeLeases_;
    uint64_t nextLeaseId_ = 1;
    uint64_t externalGeneration_ = 0;
    DeviceBudget hostBudget_{"host", 0, 0};
    std::unordered_map<BlockId, ResidentEntry, BlockIdHash> resident_;
    std::list<BlockId> lru_;
    static constexpr size_t MaxHistoryEntries = 4096;
    std::unordered_map<BlockId, std::list<uint64_t>, BlockIdHash> history_;
    std::unordered_map<uint64_t, std::list<uint64_t>> packageTrace_;
    bool memorylessAccessTracking_ = false;
    uint64_t generation_ = 0;
    uint64_t clock_ = 0;
    uint64_t evictions_ = 0;
};

}} // namespace Deep2::Beaconism