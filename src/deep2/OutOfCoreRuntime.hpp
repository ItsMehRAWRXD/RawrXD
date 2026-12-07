// ============================================================================
// OutOfCoreRuntime.hpp — Production out-of-core tensor residency runtime
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <memory>
#include <string>
#include <vector>
#include <functional>
#include <map>
#include <mutex>
#include <fstream>
#include <filesystem>
#include <limits>
#include <algorithm>

namespace rawrxd {

// Forward declarations
class Chamber;
class PlasmaGovernor;
enum class ChamberResult : uint8_t;
struct FormulaRoute;
struct ThermalState;

// Ensure telemetry namespace exists for Deep2Telemetry.hpp
namespace telemetry {}

// Runtime types
using TensorId = uint64_t;

enum class Residency : uint8_t {
    None = 0,
    RAM = 1,
    VRAM = 2,
    NVMe = 3
};

enum class PatchKind : uint8_t {
    Replace = 0,
    Merge = 1,
    Subtract = 2
};

enum class Backend : uint8_t {
    CPU = 0,
    GPU = 1
};

using PatchId = uint64_t;

struct PatchRequest {
    TensorId tensor = 0;
    PatchKind kind = PatchKind::Replace;
    uint64_t offset = 0;
    const void* data = nullptr;
    size_t size = 0;
};

struct TensorDescriptor {
    TensorId id = 0;
    std::string name;
    size_t size = 0;
    uint64_t storageOffset = 0;
    bool hasStorageBacking = false;
    Residency residency = Residency::None;
};

struct RuntimeStats {
    size_t ramUsed = 0;
    size_t vramUsed = 0;
    size_t tensorCount = 0;
};

class ResidencyLease {
public:
    ResidencyLease() = default;
    explicit ResidencyLease(TensorId id) : id_(id), valid_(true) {}
    bool valid() const { return valid_; }
    TensorId id() const { return id_; }

private:
    TensorId id_ = 0;
    bool valid_ = false;
};

class ExecutionBuffer {
public:
    ExecutionBuffer() = default;
    explicit ExecutionBuffer(std::vector<uint8_t> data) : data_(std::move(data)) {}
    const uint8_t* data() const noexcept { return data_.data(); }
    size_t size() const noexcept { return data_.size(); }
    uint8_t* mutable_data() noexcept { return data_.data(); }
    void resize(size_t n) { data_.resize(n); }

private:
    std::vector<uint8_t> data_;
};

class ExecutionBackend {
public:
    virtual ~ExecutionBackend() = default;
    virtual Backend type() const { return Backend::CPU; }
    virtual std::shared_ptr<ExecutionBuffer> upload(const uint8_t* data, size_t bytes) {
        if (!data || bytes == 0) return nullptr;
        auto buf = std::make_shared<ExecutionBuffer>();
        buf->resize(bytes);
        std::memcpy(buf->mutable_data(), data, bytes);
        return buf;
    }
    virtual bool download(const std::shared_ptr<ExecutionBuffer>& buffer, uint8_t* destination, size_t bytes) {
        if (!buffer || !destination || bytes == 0) return false;
        if (buffer->size() < bytes) return false;
        std::memcpy(destination, buffer->data(), bytes);
        return true;
    }
    virtual void release(std::shared_ptr<ExecutionBuffer>& /*buffer*/) {}
    virtual bool execute(const TensorDescriptor& /*tensor*/, const std::shared_ptr<ExecutionBuffer>& /*buffer*/) { return false; }
};

class Storage {
public:
    virtual ~Storage() = default;
    // B288 consolidation: union of the canonical fail-closed interface
    // (valid/read(uint8_t*) with false defaults) and cd01's read/write/flush/
    // size storage API. Implementations may override either read() overload;
    // the byte overload forwards to the void* one. Every default fails closed.
    virtual bool valid() const { return false; }
    virtual bool read(uint64_t offset, uint8_t* destination, size_t bytes) {
        return read(offset, static_cast<void*>(destination), bytes);
    }
    virtual bool read(uint64_t, void*, size_t) { return false; }
    virtual bool write(uint64_t, const void*, size_t) { return false; }
    virtual bool flush() { return false; }
    virtual uint64_t size() const { return 0; }
};

class FileStorage : public Storage {
public:
    explicit FileStorage(const std::string& path);
    using Storage::read;
    bool valid() const override;
    bool read(uint64_t offset, void* destination, size_t bytes) override;
    bool write(uint64_t offset, const void* source, size_t bytes) override;
    bool flush() override;
    uint64_t size() const override;
private:
    std::string path_;
    uint64_t size_ = 0;
    bool valid_ = false;
};

class CPUBackend : public ExecutionBackend {
public:
    CPUBackend() = default;
};

class OutOfCoreRuntime {
public:
    OutOfCoreRuntime(std::shared_ptr<Storage> storage,
                     size_t ramBudgetBytes, size_t vramBudgetBytes);
    virtual ~OutOfCoreRuntime();

    void setBackend(std::shared_ptr<ExecutionBackend> backend);

    // Tensor management
    void registerTensor(const TensorDescriptor& descriptor);
    // Register an immutable source extent and return its actual runtime ID.
    // A failed read publishes neither a tensor nor an accounting charge.
    TensorId registerFileTensor(const TensorDescriptor& descriptor,uint64_t offset) {
        std::lock_guard<std::mutex> lock(mutex_);
        if(!storage_||!storage_->valid()||descriptor.name.empty()||!descriptor.size||
           !fitsRamLocked(descriptor.size)||
           descriptor.size>UINT64_MAX-offset||!nextTensorId_)return 0;
        try {
            TensorEntry entry;entry.descriptor=descriptor;entry.descriptor.id=nextTensorId_;
            entry.residency=Residency::RAM;entry.descriptor.residency=Residency::RAM;
            entry.fileBacked=true;entry.sourceOffset=offset;
            entry.data.resize(descriptor.size);
            if(!storage_->read(offset,entry.data.data(),entry.data.size()))return 0;
            const auto id=nextTensorId_;
            if(!tensors_.emplace(id,std::move(entry)).second)return 0;
            ++nextTensorId_;ramUsed_+=descriptor.size;return id;
        } catch (...) { return 0; }
    }
    // Reconstruct from immutable storage, not the already modified tensor.
    // Charge the staging buffer against the same RAM ceiling during replay.
    bool restoreFileTensor(TensorId id) {
        std::lock_guard<std::mutex> lock(mutex_);
        try { return restoreFileTensorLocked(id); } catch (...) { return false; }
    }
    bool hasTensor(TensorId id) const;
    ResidencyLease acquire(TensorId id, Backend backend);
    bool execute(TensorId id);
    bool inspect(TensorId id, std::vector<uint8_t>& output) const;
    bool inspectRange(TensorId id, uint64_t offset, size_t size, std::vector<uint8_t>& output) const;
    bool overwrite(TensorId id, uint64_t offset, const void* data, size_t size);
    PatchId installPatch(const PatchRequest& request);
    PatchId installPatch(TensorId tensor, PatchKind kind, uint64_t offset,
                         const void* data, size_t size);
    bool removePatch(PatchId id);
    bool setPatchEnabled(PatchId id, bool enabled);
    bool reapplyPatches(TensorId id);
    Residency residency(TensorId id) const;
    bool evict(TensorId id);
    RuntimeStats stats() const;
    void clearStats();
    size_t ramUsed() const;
    size_t vramUsed() const;
    size_t ramBudget() const;
    size_t vramBudget() const;
    size_t tensorSize(TensorId id) const;
    size_t residentBytes(Residency tier) const;
    size_t patchCount() const;
    bool canFitRAM(size_t bytes) const;
    bool canFitVRAM(size_t bytes) const;
    bool setRamBudget(size_t bytes);
    bool setVramBudget(size_t bytes);
    std::vector<TensorId> tensorIds() const;
    std::vector<TensorId> residentTensorIds(Residency tier) const;
    bool evictAll();
    bool evictResidency(Residency tier);
    bool hasBackend() const;
    Backend backendType() const;
    bool removeTensor(TensorId id);
    bool clearPatches();
    bool patchExists(PatchId id) const;
    bool patchEnabled(PatchId id) const;
    size_t patchSize(PatchId id) const;
    TensorId patchTensor(PatchId id) const;
    size_t tensorCount() const;
    bool empty() const;
    bool storageReady() const;
    uint64_t storageSize() const;
    bool loadFromStorage(TensorId id, uint64_t offset);
    bool flushDevice(TensorId id);
    bool promoteToGPU(TensorId id);
    bool demoteToRAM(TensorId id);
    bool validateAccounting() const;
    bool loadTensor(TensorId id);
    bool releaseDevice(TensorId id);
    bool touch(TensorId id);
    uint64_t lastTouch(TensorId id) const;
    bool isDirty(TensorId id) const;
    bool markClean(TensorId id);
    bool flushDirty(TensorId id);
    size_t flushAllDirty();
    bool syncDeviceToRAM(TensorId id);
    bool syncRAMToDevice(TensorId id);
    bool syncDeviceToStorage(TensorId id);
    bool syncStorageToDevice(TensorId id);
    bool persistBeforeEvict(TensorId id);
    bool safeEvict(TensorId id);
    size_t safeEvictResidency(Residency tier);
    size_t safeEvictAll();
    bool invalidateDevice(TensorId id);
    bool patchAndSync(TensorId id);
    size_t patchAndSyncAll();
    bool reloadAndPatch(TensorId id);
    size_t reloadAndPatchAll();
    bool coherent(TensorId id) const;
    size_t coherentCount() const;
    bool isStorageBacked(TensorId id) const;
    uint64_t storageOffset(TensorId id) const;
    bool setStorageBacking(TensorId id, uint64_t offset);
    TensorId leastRecentlyUsed(Residency tier) const;
    bool evictLeastRecentlyUsed(Residency tier);
    double ramPressure() const;
    double vramPressure() const;
    bool aboveRamPressure(double threshold) const;
    bool aboveVramPressure(double threshold) const;
    size_t evictUntilRamPressure(double threshold);
    size_t evictUntilVramPressure(double threshold);
    bool prefetchCPU(TensorId id);
    bool prefetchGPU(TensorId id);
    size_t prefetchCPU(const std::vector<TensorId>& ids);
    size_t prefetchGPU(const std::vector<TensorId>& ids);
    bool executeCPU(TensorId id);
    bool executeGPU(TensorId id);
    bool hasDeviceBuffer(TensorId id) const;
    size_t deviceBufferSize(TensorId id) const;
    bool downloadDevice(TensorId id);
    bool uploadDevice(TensorId id);
    bool reloadStorageBacked(TensorId id);
    size_t reloadStorageBacked(const std::vector<TensorId>& ids);
    bool validateTensor(TensorId id) const;
    bool validateStorageRange(TensorId id) const;
    bool validateBudgets() const;
    size_t storageBackedCount() const;
    size_t dirtyCount() const;
    size_t cpuResidentCount() const;
    size_t gpuResidentCount() const;
    size_t nvmeResidentCount() const;
    bool setResidency(TensorId id, Residency tier);
    bool markNVMe(TensorId id);
    bool restoreFromNVMe(TensorId id);
    size_t restoreAllFromNVMe();
    size_t promoteManyToGPU(const std::vector<TensorId>& ids);
    size_t demoteManyToRAM(const std::vector<TensorId>& ids);
    size_t totalTensorBytes() const;
    size_t largestTensorBytes() const;
    TensorId largestTensor() const;
    RuntimeStats recomputeStats() const;
    bool prefetchNext(TensorId current, Backend backend);
    size_t prefetchWindow(TensorId first, size_t count, Backend backend);
    std::vector<TensorId> orderedTensorIds() const;
    TensorId nextTensor(TensorId current) const;
    TensorId previousTensor(TensorId current) const;
    bool ensureRAM(TensorId id);
    bool ensureVRAM(TensorId id);
    bool ensureNVMe(TensorId id);
    bool prepareForExecution(TensorId id, Backend backend);
    bool executePrepared(TensorId id);
    bool retireAfterExecution(TensorId id, Residency target);
    size_t retireBefore(TensorId id, Residency target);
    size_t prefetchAfter(TensorId id, size_t count, Backend backend);
    bool canExecute(TensorId id, Backend backend) const;
    Residency preferredResidency(Backend backend) const;
    bool applyPressurePolicy(double ramHigh, double vramHigh);
    size_t spillCleanToNVMe(size_t targetBytes);
    size_t demoteGPUToRAM(size_t targetBytes);
    size_t freeRAMBytes() const;
    size_t freeVRAMBytes() const;
    bool reserveRAM(size_t bytes) const;
    bool reserveVRAM(size_t bytes) const;
    bool admit(TensorId id, Backend backend) const;
    bool admitWindow(const std::vector<TensorId>& ids, Backend backend) const;
    size_t windowBytes(const std::vector<TensorId>& ids) const;
    size_t additionalBytes(TensorId id, Backend backend) const;
    size_t windowAdditionalBytes(const std::vector<TensorId>& ids, Backend backend) const;
    std::vector<TensorId> lruOrder(Residency tier) const;
    std::vector<TensorId> dirtyTensorIds() const;
    std::vector<TensorId> cleanTensorIds() const;
    size_t cleanResidentBytes(Residency tier) const;
    size_t dirtyResidentBytes(Residency tier) const;
    bool beginStep(TensorId id, Backend backend, size_t lookahead);
    bool endStep(TensorId id, Residency retireTarget);
    size_t runSequential(const std::vector<TensorId>& ids, Backend backend, size_t lookahead, Residency retireTarget);
    bool pin(TensorId id);
    bool unpin(TensorId id);
    bool isPinned(TensorId id) const;
    size_t pinnedCount() const;
    size_t pinnedBytes() const;
    bool setPressureTargets(double ramTarget, double vramTarget);
    double ramPressureTarget() const;
    double vramPressureTarget() const;
    size_t enforcePressureTargets();
    bool automaticEviction() const;
    void setAutomaticEviction(bool enabled);
    uint64_t touchClock() const;
    bool flushDirtyWindow(const std::vector<TensorId>& ids);
    size_t flushDirtyResidency(Residency tier);
    bool persistAndDemote(TensorId id, Residency target);
    bool patchReplace(PatchId id, const void* data, size_t size);
    bool patchResize(PatchId id, size_t size, uint8_t fill);
    bool patchMove(PatchId id, uint64_t offset);
    bool patchRetarget(PatchId id, TensorId tensor);
    bool patchSetKind(PatchId id, PatchKind kind);
    PatchKind patchKind(PatchId id) const;
    uint64_t patchOffset(PatchId id) const;
    std::vector<PatchId> patchIds() const;
    std::vector<PatchId> tensorPatchIds(TensorId id) const;
    size_t enabledPatchCount() const;
    size_t disabledPatchCount() const;
    size_t tensorPatchCount(TensorId id) const;
    bool enableTensorPatches(TensorId id);
    bool disableTensorPatches(TensorId id);
    bool removeTensorPatches(TensorId id);
    bool flushAndEvict(TensorId id);
    size_t flushAndEvictMany(const std::vector<TensorId>& ids);
    size_t flushAndEvictCleanFirst(size_t targetBytes);
    size_t reclaimRAM(size_t targetBytes);
    size_t reclaimVRAM(size_t targetBytes);
    bool ensureBudgetFor(TensorId id, Backend backend);
    bool ensureWindowBudget(const std::vector<TensorId>& ids, Backend backend);
    size_t reclaimForRAM(size_t bytes);
    size_t reclaimForVRAM(size_t bytes);
    bool canPersist(TensorId id) const;
    bool canEvictSafely(TensorId id) const;
    size_t evictableBytes(Residency tier) const;
    size_t dirtyEvictableBytes(Residency tier) const;
    size_t cleanEvictableBytes(Residency tier) const;
    bool quiesce();    size_t ramTargetBytes() const;
    size_t vramTargetBytes() const;
    size_t ramOverTargetBytes() const;
    size_t vramOverTargetBytes() const;
    bool pressureTargetsSatisfied() const;
    size_t pinnedResidentBytes(Residency tier) const;
    size_t unpinnedResidentBytes(Residency tier) const;
    size_t totalDirtyBytes() const;
    size_t totalCleanBytes() const;
    size_t storageBackedBytes() const;
    size_t coherentBytes() const;
    size_t incoherentCount() const;
    size_t executableCount(Backend backend) const;
    size_t admittedCount(Backend backend) const;
    bool validateAllTensors() const;    size_t pinMany(const std::vector<TensorId>& ids);
    size_t unpinMany(const std::vector<TensorId>& ids);
    size_t touchMany(const std::vector<TensorId>& ids);
    size_t ensureRAMMany(const std::vector<TensorId>& ids);
    size_t ensureVRAMMany(const std::vector<TensorId>& ids);
    size_t ensureNVMeMany(const std::vector<TensorId>& ids);
    size_t persistMany(const std::vector<TensorId>& ids);
    size_t safeEvictMany(const std::vector<TensorId>& ids);
    size_t coherentMany(const std::vector<TensorId>& ids) const;
    size_t validateMany(const std::vector<TensorId>& ids) const;
    size_t patchAndSyncMany(const std::vector<TensorId>& ids);
    size_t reloadAndPatchMany(const std::vector<TensorId>& ids);
    size_t prepareMany(const std::vector<TensorId>& ids, Backend backend);
    size_t executePreparedMany(const std::vector<TensorId>& ids);
    size_t retireMany(const std::vector<TensorId>& ids, Residency target);


    bool pinWindow(const std::vector<TensorId>& ids);
    bool unpinWindow(const std::vector<TensorId>& ids);
    bool prepareWindow(const std::vector<TensorId>& ids, Backend backend);
    bool retireWindow(const std::vector<TensorId>& ids, Residency target);
    bool executeWindow(const std::vector<TensorId>& ids, Backend backend, Residency retireTarget);
    bool touchWindow(const std::vector<TensorId>& ids);
    bool validateWindow(const std::vector<TensorId>& ids) const;
    bool windowCoherent(const std::vector<TensorId>& ids) const;
    size_t windowResidentBytes(const std::vector<TensorId>& ids, Residency tier) const;
    size_t windowDirtyBytes(const std::vector<TensorId>& ids) const;
    size_t windowPinnedBytes(const std::vector<TensorId>& ids) const;
    size_t windowStorageBackedBytes(const std::vector<TensorId>& ids) const;
    bool flushWindow(const std::vector<TensorId>& ids);
    bool patchWindow(const std::vector<TensorId>& ids);
    bool reloadWindow(const std::vector<TensorId>& ids);
    bool ensureWindowRAM(const std::vector<TensorId>& ids);
    bool ensureWindowVRAM(const std::vector<TensorId>& ids);
    bool ensureWindowNVMe(const std::vector<TensorId>& ids);
    std::vector<TensorId> fitWindow(const std::vector<TensorId>& ids, Backend backend) const;
    size_t fitWindowCount(const std::vector<TensorId>& ids, Backend backend) const;
    size_t maxWindowBytes(Backend backend) const;
    bool windowFits(const std::vector<TensorId>& ids, Backend backend) const;
    std::vector<TensorId> splitWindow(const std::vector<TensorId>& ids, Backend backend) const;
    std::vector<TensorId> overflowWindow(const std::vector<TensorId>& ids, Backend backend) const;
    size_t overflowWindowBytes(const std::vector<TensorId>& ids, Backend backend) const;
    bool admitAndPrepareWindow(const std::vector<TensorId>& ids, Backend backend);
    bool executeFittedWindow(const std::vector<TensorId>& ids, Backend backend, Residency retireTarget);
    size_t executeWindowBatches(const std::vector<TensorId>& ids, Backend backend, Residency retireTarget);
    bool prefetchFittedWindow(const std::vector<TensorId>& ids, Backend backend);
    size_t fittedWindowBytes(const std::vector<TensorId>& ids, Backend backend) const;
    double fittedWindowRatio(const std::vector<TensorId>& ids, Backend backend) const;
    bool hasWindowCapacity(Backend backend) const;
    size_t availableWindowBytes(Backend backend) const;
    bool pinWorkingSet(const std::vector<TensorId>& ids);
    bool unpinWorkingSet(const std::vector<TensorId>& ids);
    bool prepareWorkingSet(const std::vector<TensorId>& ids, Backend backend);
    bool retireWorkingSet(const std::vector<TensorId>& ids, Residency target);
    bool workingSetResident(const std::vector<TensorId>& ids, Residency tier) const;
    bool workingSetCoherent(const std::vector<TensorId>& ids) const;
    size_t workingSetBytes(const std::vector<TensorId>& ids) const;
    size_t workingSetPinnedBytes(const std::vector<TensorId>& ids) const;
    size_t workingSetDirtyBytes(const std::vector<TensorId>& ids) const;
    bool flushWorkingSet(const std::vector<TensorId>& ids);
    bool patchWorkingSet(const std::vector<TensorId>& ids);
    bool reloadWorkingSet(const std::vector<TensorId>& ids);
    bool executeWorkingSet(const std::vector<TensorId>& ids, Backend backend, Residency retireTarget);
    bool canAdmitWorkingSet(const std::vector<TensorId>& ids, Backend backend) const;
    double workingSetPressure(const std::vector<TensorId>& ids, Backend backend) const;
    size_t windowAdditionalRAMBytes(const std::vector<TensorId>& ids) const;
    size_t windowAdditionalVRAMBytes(const std::vector<TensorId>& ids) const;
    size_t windowAlreadyRAMBytes(const std::vector<TensorId>& ids) const;
    size_t windowAlreadyVRAMBytes(const std::vector<TensorId>& ids) const;
    size_t windowNVMeBytes(const std::vector<TensorId>& ids) const;
    size_t windowMissingCount(const std::vector<TensorId>& ids) const;
    size_t windowPinnedCount(const std::vector<TensorId>& ids) const;
    size_t windowDirtyCount(const std::vector<TensorId>& ids) const;
    size_t windowStorageBackedCount(const std::vector<TensorId>& ids) const;
    std::vector<TensorId> windowMissingIds(const std::vector<TensorId>& ids) const;
    std::vector<TensorId> windowMaterializationIds(const std::vector<TensorId>& ids, Backend backend) const;
    bool windowAllPresent(const std::vector<TensorId>& ids) const;
    bool windowAllStorageValid(const std::vector<TensorId>& ids) const;
    bool windowAdmissionConsistent(const std::vector<TensorId>& ids, Backend backend) const;
    size_t windowReclaimRequired(const std::vector<TensorId>& ids, Backend backend) const;
    std::vector<std::vector<TensorId>> planWindowBatches(const std::vector<TensorId>& ids, Backend backend) const;
    size_t plannedBatchCount(const std::vector<TensorId>& ids, Backend backend) const;
    size_t plannedLargestBatchBytes(const std::vector<TensorId>& ids, Backend backend) const;
    size_t plannedSmallestBatchBytes(const std::vector<TensorId>& ids, Backend backend) const;
    bool plannedBatchesCoverAll(const std::vector<TensorId>& ids, Backend backend) const;
    bool plannedBatchesFit(const std::vector<TensorId>& ids, Backend backend) const;
    std::vector<TensorId> plannedBatch(const std::vector<TensorId>& ids, Backend backend, size_t index) const;
    bool preparePlannedBatch(const std::vector<TensorId>& ids, Backend backend, size_t index);
    bool executePlannedBatch(const std::vector<TensorId>& ids, Backend backend, Residency retireTarget, size_t index);
    size_t executePlannedBatches(const std::vector<TensorId>& ids, Backend backend, Residency retireTarget);
    size_t plannedMaterializationBytes(const std::vector<TensorId>& ids, Backend backend) const;
    size_t plannedResidentReuseBytes(const std::vector<TensorId>& ids, Backend backend) const;
    double plannedReuseRatio(const std::vector<TensorId>& ids, Backend backend) const;
    bool planRequiresReclaim(const std::vector<TensorId>& ids, Backend backend) const;
    size_t planReclaimBytes(const std::vector<TensorId>& ids, Backend backend) const;
    bool abortWindow(const std::vector<TensorId>& ids);
    bool prepareWindowChecked(const std::vector<TensorId>& ids, Backend backend);
    bool executeWindowChecked(const std::vector<TensorId>& ids, Backend backend, Residency retireTarget);
    bool validateWindowPlan(const std::vector<TensorId>& ids, Backend backend) const;
    bool windowHasDuplicates(const std::vector<TensorId>& ids) const;
    std::vector<TensorId> uniqueWindow(const std::vector<TensorId>& ids) const;
    size_t uniqueWindowBytes(const std::vector<TensorId>& ids) const;
    size_t uniqueWindowAdditionalBytes(const std::vector<TensorId>& ids, Backend backend) const;
    bool uniqueWindowFits(const std::vector<TensorId>& ids, Backend backend) const;
    bool windowPinnedExactly(const std::vector<TensorId>& ids) const;
    bool windowReadyForExecution(const std::vector<TensorId>& ids, Backend backend) const;
    bool windowRetiredTo(const std::vector<TensorId>& ids, Residency target) const;
    size_t windowInvalidTensorCount(const std::vector<TensorId>& ids) const;
    std::vector<TensorId> windowInvalidTensorIds(const std::vector<TensorId>& ids) const;
    bool certifyWindowState(const std::vector<TensorId>& ids, Backend backend) const;
    bool canRetire(TensorId id, Residency target) const;
    bool canRetireWindow(const std::vector<TensorId>& ids, Residency target) const;
    size_t retirementPersistBytes(const std::vector<TensorId>& ids, Residency target) const;
    size_t retirementBlockedCount(const std::vector<TensorId>& ids, Residency target) const;
    std::vector<TensorId> retirementBlockedIds(const std::vector<TensorId>& ids, Residency target) const;
    bool persistWindowForRetirement(const std::vector<TensorId>& ids, Residency target);
    bool retireWindowChecked(const std::vector<TensorId>& ids, Residency target);
    bool windowCleanForNVMe(const std::vector<TensorId>& ids) const;
    bool windowStorageReadyForNVMe(const std::vector<TensorId>& ids) const;
    size_t windowUnbackedDirtyBytes(const std::vector<TensorId>& ids) const;
    size_t windowBackedDirtyBytes(const std::vector<TensorId>& ids) const;
    bool canAbortWithoutLoss(const std::vector<TensorId>& ids) const;
    bool abortWindowChecked(const std::vector<TensorId>& ids);
    bool executeWindowDurable(const std::vector<TensorId>& ids, Backend backend, Residency retireTarget);
    bool certifyRetirement(const std::vector<TensorId>& ids, Residency target) const;
    size_t windowRAMBytes(const std::vector<TensorId>& ids) const;
    size_t windowVRAMBytes(const std::vector<TensorId>& ids) const;
    size_t windowResidentBytes(const std::vector<TensorId>& ids) const;
    size_t windowCleanBytes(const std::vector<TensorId>& ids) const;
    size_t windowDirtyBytesExact(const std::vector<TensorId>& ids) const;
    size_t windowPinnedBytesExact(const std::vector<TensorId>& ids) const;
    size_t windowCoherentBytes(const std::vector<TensorId>& ids) const;
    size_t windowExecutableCount(const std::vector<TensorId>& ids, Backend backend) const;
    size_t windowAdmittedCount(const std::vector<TensorId>& ids, Backend backend) const;
    bool windowAccountingValid(const std::vector<TensorId>& ids) const;
    bool windowPersistenceReady(const std::vector<TensorId>& ids) const;
    bool windowFullyCoherent(const std::vector<TensorId>& ids) const;
    bool windowFullyExecutable(const std::vector<TensorId>& ids, Backend backend) const;
    bool windowFullyAdmitted(const std::vector<TensorId>& ids, Backend backend) const;
    size_t prefetchMaterializationWindow(const std::vector<TensorId>& ids, Backend backend);
    size_t prefetchReuseWindow(const std::vector<TensorId>& ids, Backend backend);
    bool prefetchWindowChecked(const std::vector<TensorId>& ids, Backend backend);
    std::vector<TensorId> nextWindow(const std::vector<TensorId>& order, size_t position, size_t count) const;
    std::vector<TensorId> lookaheadWindow(const std::vector<TensorId>& order, size_t position, size_t lookahead) const;
    bool prepareLookahead(const std::vector<TensorId>& order, size_t position, size_t lookahead, Backend backend);
    size_t materializedLookaheadBytes(const std::vector<TensorId>& order, size_t position, size_t lookahead, Backend backend) const;
    size_t reusableLookaheadBytes(const std::vector<TensorId>& order, size_t position, size_t lookahead, Backend backend) const;
    double lookaheadReuseRatio(const std::vector<TensorId>& order, size_t position, size_t lookahead, Backend backend) const;
    bool lookaheadFits(const std::vector<TensorId>& order, size_t position, size_t lookahead, Backend backend) const;
    size_t lookaheadReclaimBytes(const std::vector<TensorId>& order, size_t position, size_t lookahead, Backend backend) const;
    size_t adaptiveLookahead(const std::vector<TensorId>& order, size_t position, size_t requested, Backend backend) const;
    bool prepareAdaptiveLookahead(const std::vector<TensorId>& order, size_t position, size_t requested, Backend backend);
    size_t advanceSequentialWindow(const std::vector<TensorId>& order, size_t position, size_t requested, Backend backend, Residency retireTarget);
    bool certifyLookahead(const std::vector<TensorId>& order, size_t position, size_t lookahead, Backend backend) const;
    bool invariantNoDirtyNVMe() const;
    bool invariantDeviceResidency() const;
    bool invariantStorageRanges() const;
    bool invariantPinnedTensorsPresent() const;
    bool invariantBudgets() const;
    bool invariantAccounting() const;
    bool invariantPatchTargets() const;
    size_t invalidStorageRangeCount() const;
    size_t dirtyNVMeCount() const;
    size_t orphanDeviceBufferCount() const;
    size_t invalidPatchTargetCount() const;
    size_t overBudgetBytes() const;
    bool runtimeCoherent() const;
    bool runtimeDurable() const;
    bool certifyRuntimeState() const;
    size_t dirtyBytes(Residency tier) const;
    size_t pinnedCount(Residency tier) const;
    size_t storageBackedCount(Residency tier) const;
    size_t storageBackedBytes(Residency tier) const;
    size_t invalidTensorCount() const;
    std::vector<TensorId> invalidTensorIds() const;
    std::vector<TensorId> nonExecutableTensorIds(Backend backend) const;
    std::vector<TensorId> incoherentTensorIds() const;
    std::vector<TensorId> unbackedDirtyTensorIds() const;
    std::vector<TensorId> backedDirtyTensorIds() const;
    std::vector<TensorId> orphanDeviceBufferIds() const;
    std::vector<PatchId> orphanPatchIds() const;
    size_t patchBytes() const;
    size_t dirtyStorageBackedBytes() const;
    size_t dirtyUnbackedBytes() const;
    std::vector<TensorId> reclaimCandidates(Residency tier, bool cleanFirst) const;
    std::vector<TensorId> dirtyReclaimCandidates(Residency tier) const;
    std::vector<TensorId> cleanReclaimCandidates(Residency tier) const;
    size_t reclaimCandidateBytes(Residency tier, bool cleanFirst) const;
    size_t reclaimCandidateCount(Residency tier, bool cleanFirst) const;
    size_t reclaimableRAMBytes(bool cleanFirst) const;
    size_t reclaimableVRAMBytes(bool cleanFirst) const;
    size_t requiredRAMReclaim(size_t requestedBytes) const;
    size_t requiredVRAMReclaim(size_t requestedBytes) const;
    bool canReclaimRAM(size_t requestedBytes) const;
    bool canReclaimVRAM(size_t requestedBytes) const;
    size_t reclaimRAMCandidates(size_t requestedBytes, bool cleanFirst);
    size_t reclaimVRAMCandidates(size_t requestedBytes, bool cleanFirst);
    bool pressurePolicyCanSatisfyTargets() const;
    size_t pressurePolicyBlockedBytes() const;
    std::vector<TensorId> reclaimPlan(Residency tier, size_t targetBytes, bool cleanFirst) const;
    size_t reclaimPlanBytes(Residency tier, size_t targetBytes, bool cleanFirst) const;
    bool reclaimPlanSatisfies(Residency tier, size_t targetBytes, bool cleanFirst) const;
    bool validateReclaimPlan(const std::vector<TensorId>& ids, Residency tier) const;
    size_t reclaimPlanPinnedCount(const std::vector<TensorId>& ids) const;
    size_t reclaimPlanDirtyCount(const std::vector<TensorId>& ids) const;
    size_t reclaimPlanUnpersistableCount(const std::vector<TensorId>& ids) const;
    size_t reclaimPlanStorageBytes(const std::vector<TensorId>& ids) const;
    bool executeRAMReclaimPlan(const std::vector<TensorId>& ids);
    bool executeVRAMReclaimPlan(const std::vector<TensorId>& ids);
    size_t reclaimRAMPlan(size_t targetBytes, bool cleanFirst);
    size_t reclaimVRAMPlan(size_t targetBytes, bool cleanFirst);
    size_t reclaimPlanActualBytes(const std::vector<TensorId>& ids, Residency originalTier) const;
    bool pressureTargetsCanBeReached() const;
    bool certifyPressureTargets() const;
    bool executionWindowPreflight(const std::vector<TensorId>& ids, Backend backend) const;
    bool executionWindowPostflight(const std::vector<TensorId>& ids, Backend backend) const;
    bool executionWindowCommit(const std::vector<TensorId>& ids, Backend backend, Residency target);
    size_t executeWindowCompletedCount(const std::vector<TensorId>& ids, Backend backend);
    size_t executeWindowFailedCount(const std::vector<TensorId>& ids, Backend backend);
    std::vector<TensorId> executionWindowBlockedIds(const std::vector<TensorId>& ids, Backend backend) const;
    std::vector<TensorId> executionWindowIncoherentIds(const std::vector<TensorId>& ids) const;
    std::vector<TensorId> executionWindowUnpersistableIds(const std::vector<TensorId>& ids) const;
    bool executionWindowAllResident(const std::vector<TensorId>& ids, Backend backend) const;
    bool executionWindowAllCoherent(const std::vector<TensorId>& ids) const;
    bool executionWindowAllPinned(const std::vector<TensorId>& ids) const;
    bool executionWindowWithinBudget(const std::vector<TensorId>& ids, Backend backend) const;
    size_t executionWindowRequiredBytes(const std::vector<TensorId>& ids, Backend backend) const;
    size_t executionWindowReclaimBytes(const std::vector<TensorId>& ids, Backend backend) const;
    bool certifyExecutionWindow(const std::vector<TensorId>& ids, Backend backend) const;
    size_t windowInvalidStorageCount(const std::vector<TensorId>& ids) const;
    size_t windowOrphanDeviceCount(const std::vector<TensorId>& ids) const;
    size_t windowUnbackedDirtyCount(const std::vector<TensorId>& ids) const;
    size_t windowBackedDirtyCount(const std::vector<TensorId>& ids) const;
    size_t windowInvalidPatchCount(const std::vector<TensorId>& ids) const;
    bool windowCanRetire(const std::vector<TensorId>& ids, Residency target) const;
    size_t windowRetirementBlockedCount(const std::vector<TensorId>& ids, Residency target) const;
    size_t windowRetirementPersistBytes(const std::vector<TensorId>& ids, Residency target) const;
    bool windowCanAbortSafely(const std::vector<TensorId>& ids) const;
    bool windowCanExecuteSafely(const std::vector<TensorId>& ids, Backend backend) const;
    bool windowCanPersistSafely(const std::vector<TensorId>& ids) const;
    bool windowCanReclaimSafely(const std::vector<TensorId>& ids) const;
    bool validateRuntimeBeforeExecution(const std::vector<TensorId>& ids, Backend backend) const;
    bool validateRuntimeAfterExecution(const std::vector<TensorId>& ids, Residency target) const;
    bool validateRuntimeForShutdown() const;
    bool retireWindowPreflight(const std::vector<TensorId>& ids, Residency target) const;
    bool retireWindowCommit(const std::vector<TensorId>& ids, Residency target);
    bool windowAllUnpinned(const std::vector<TensorId>& ids) const;
    bool windowAllPinned(const std::vector<TensorId>& ids) const;
    size_t windowPinnedCountExact(const std::vector<TensorId>& ids) const;
    size_t windowUnpinnedCountExact(const std::vector<TensorId>& ids) const;
    size_t windowDirtyStorageBytes(const std::vector<TensorId>& ids) const;
    size_t windowDirtyUnbackedBytes(const std::vector<TensorId>& ids) const;
    size_t windowDirtyPersistableCount(const std::vector<TensorId>& ids) const;
    size_t windowDirtyUnpersistableCount(const std::vector<TensorId>& ids) const;
    bool windowAllDirtyPersistable(const std::vector<TensorId>& ids) const;
    bool windowAllStorageRangesValid(const std::vector<TensorId>& ids) const;
    bool windowAllRetired(const std::vector<TensorId>& ids, Residency target) const;
    bool windowRetirementAtomicPreconditions(const std::vector<TensorId>& ids, Residency target) const;
    bool certifyWindowRetirement(const std::vector<TensorId>& ids, Residency target) const;

private:
    bool fitsRamLocked(size_t extra) const {
        if(ramUsed_>ramBudgetBytes_)return false;
        size_t remaining=ramBudgetBytes_-ramUsed_;
        for(const auto& kv:patches_) {
            if(kv.second.data.size()>remaining)return false;
            remaining-=kv.second.data.size();
        }
        return extra<=remaining;
    }
    bool restoreFileTensorLocked(TensorId id) {
        auto it=tensors_.find(id);
        if(it==tensors_.end()||!it->second.fileBacked||!storage_||!storage_->valid())return false;
        auto& t=it->second;const auto size=t.descriptor.size;
        if(!fitsRamLocked(size))return false;
        std::vector<uint8_t> pending(size);
        if(!storage_->read(t.sourceOffset,pending.data(),size))return false;
        for(const auto& kv:patches_){const auto& p=kv.second;
            if(p.tensor!=id||!p.enabled)continue;
            if(p.kind!=PatchKind::Replace||p.offset>size||p.data.size()>size-p.offset)return false;
            std::memcpy(pending.data()+static_cast<size_t>(p.offset),p.data.data(),p.data.size());
        }
        t.data.swap(pending);return true;
    }
    struct TensorEntry {
        TensorDescriptor descriptor;
        std::vector<uint8_t> data;
        std::shared_ptr<ExecutionBuffer> deviceBuffer;
        Residency residency = Residency::None;
        bool dirty = false;
        bool pinned = false;
        uint64_t lastTouch = 0;
        bool patchEnabled = true;
        bool fileBacked = false;
        uint64_t sourceOffset = 0;
    };

    struct PatchEntry {
        PatchId id;
        TensorId tensor;
        PatchKind kind;
        uint64_t offset;
        std::vector<uint8_t> data;
        bool enabled = true;
    };

    std::shared_ptr<Storage> storage_;
    std::shared_ptr<ExecutionBackend> backend_;
    size_t ramBudgetBytes_;
    size_t vramBudgetBytes_;
    size_t ramUsed_ = 0;
    size_t vramUsed_ = 0;

    mutable std::mutex mutex_;
    std::map<TensorId, TensorEntry> tensors_;
    std::map<PatchId, PatchEntry> patches_;
    PatchId nextPatchId_ = 1;
    TensorId nextTensorId_ = 1;
    uint64_t touchClock_ = 1;
    double ramPressureTarget_ = 0.85;
    double vramPressureTarget_ = 0.85;
    bool automaticEviction_ = true;
};

} // namespace rawrxd
