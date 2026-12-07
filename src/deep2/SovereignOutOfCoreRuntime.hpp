#pragma once

#include "OutOfCoreRuntime.hpp"
#include <cstdint>
#include <cstddef>
#include <memory>
#include <string>
#include <vector>
#include <mutex>
#include <functional>

namespace rawrxd {

// Forward declarations
class Chamber;
class PlasmaGovernor;
enum class ChamberResult : uint8_t;
struct FormulaRoute;
struct ThermalState;

class SovereignOutOfCoreRuntime {
public:
    struct Config {
        std::size_t ramBudgetBytes = 8ull * 1024 * 1024 * 1024;
        std::size_t vramBudgetBytes = 0;
        bool enableCPU = true;
        bool enableGPU = false;
        bool automaticEviction = true;
        bool automaticPatchReapply = true;
    };

    struct TensorView {
        TensorId id = 0;
        const std::uint8_t* data = nullptr;
        std::size_t size = 0;
        Residency residency = Residency::None;
        std::uint64_t generation = 0;
    };

    struct PatchRequest {
        TensorId tensor = 0;
        PatchKind kind = PatchKind::Replace;
        std::uint64_t offset = 0;
        const void* data = nullptr;
        std::size_t size = 0;
    };

    explicit SovereignOutOfCoreRuntime(const Config& config);
    ~SovereignOutOfCoreRuntime();
    SovereignOutOfCoreRuntime(const SovereignOutOfCoreRuntime&) = delete;
    SovereignOutOfCoreRuntime& operator=(const SovereignOutOfCoreRuntime&) = delete;

    bool openModelFile(const std::string& path);
    bool attachStorage(std::shared_ptr<Storage> storage);
    bool storageReady() const;

    void setCPUBackend(std::shared_ptr<ExecutionBackend> backend);
    void setGPUBackend(std::shared_ptr<ExecutionBackend> backend);
    bool hasCPUBackend() const;
    bool hasGPUBackend() const;

    bool registerTensor(const TensorDescriptor& descriptor);
    bool registerTensors(const std::vector<TensorDescriptor>& tensors);
    bool containsTensor(TensorId id) const;
    std::size_t tensorCount() const;

    ResidencyLease acquireCPU(TensorId id);
    ResidencyLease acquireGPU(TensorId id);
    bool executeCPU(TensorId id);
    bool executeGPU(TensorId id);

    bool inspect(TensorId id, std::vector<std::uint8_t>& output);
    bool inspectRange(TensorId id, std::uint64_t offset, std::size_t size, std::vector<std::uint8_t>& output);
    bool overwrite(TensorId id, std::uint64_t offset, const void* data, std::size_t size);

    PatchId installPatch(const PatchRequest& request);
    bool removePatch(PatchId id);
    bool enablePatch(PatchId id);
    bool disablePatch(PatchId id);
    bool reapplyPatches(TensorId id);

    Residency residency(TensorId id) const;
    bool evict(TensorId id);
    bool reload(TensorId id, Backend backend);

    RuntimeStats stats() const;
    void resetStats();
    std::size_t ramUsed() const;
    std::size_t vramUsed() const;
    bool syncDeviceToRAM(TensorId id);
    bool syncRAMToDevice(TensorId id);
    bool syncDeviceToStorage(TensorId id);
    bool syncStorageToDevice(TensorId id);
    bool persistBeforeEvict(TensorId id);
    bool safeEvict(TensorId id);
    std::size_t safeEvictResidency(Residency tier);
    std::size_t safeEvictAll();
    bool invalidateDevice(TensorId id);
    bool patchAndSync(TensorId id);
    std::size_t patchAndSyncAll();
    bool reloadAndPatch(TensorId id);
    std::size_t reloadAndPatchAll();
    bool coherent(TensorId id) const;
    std::size_t coherentCount() const;
    bool flushDirtyWindow(const std::vector<TensorId>& ids);
    std::size_t flushDirtyResidency(Residency tier);
    bool persistAndDemote(TensorId id, Residency target);
    bool flushAndEvict(TensorId id);
    std::size_t flushAndEvictMany(const std::vector<TensorId>& ids);
    std::size_t reclaimRAM(std::size_t targetBytes);
    std::size_t reclaimVRAM(std::size_t targetBytes);
    bool ensureBudgetFor(TensorId id, Backend backend);
    bool ensureWindowBudget(const std::vector<TensorId>& ids, Backend backend);
    bool canPersist(TensorId id) const;
    bool canEvictSafely(TensorId id) const;
    std::size_t evictableBytes(Residency tier) const;
    std::size_t dirtyEvictableBytes(Residency tier) const;
    std::size_t cleanEvictableBytes(Residency tier) const;
    bool quiesce();
    Config config() const;
    bool initialized() const;
    std::size_t tensorSize(TensorId id) const;
    std::size_t patchCount() const;
    bool canFitRAM(std::size_t bytes) const;
    bool canFitVRAM(std::size_t bytes) const;
    std::vector<TensorId> tensorIds() const;
    bool removeTensor(TensorId id);
    bool clearPatches();
    bool patchExists(PatchId id) const;
    bool loadFromStorage(TensorId id, std::uint64_t offset);
    bool promoteToGPU(TensorId id);
    bool demoteToRAM(TensorId id);
    bool validateAccounting() const;
    double ramPressure() const;
    double vramPressure() const;
    bool applyPressurePolicy(double ramHigh, double vramHigh);
    bool beginStep(TensorId id, Backend backend, std::size_t lookahead);
    bool endStep(TensorId id, Residency retireTarget);
    std::size_t runSequential(const std::vector<TensorId>& ids, Backend backend, std::size_t lookahead, Residency retireTarget);
    bool pin(TensorId id);
    bool unpin(TensorId id);
    bool isPinned(TensorId id) const;
    std::size_t pinnedCount() const;
    std::size_t pinnedBytes() const;
    bool setPressureTargets(double ramTarget, double vramTarget);
    std::size_t enforcePressureTargets();
    bool automaticEviction() const;
    void setAutomaticEviction(bool enabled);
    std::size_t freeRAMBytes() const;
    std::size_t freeVRAMBytes() const;
    bool admit(TensorId id, Backend backend) const;
    bool prefetchNext(TensorId current, Backend backend);
    std::size_t prefetchAfter(TensorId id, std::size_t count, Backend backend);
    TensorId nextTensor(TensorId current) const;
    TensorId previousTensor(TensorId current) const;
    std::vector<TensorId> orderedTensorIds() const;
    std::vector<TensorId> dirtyTensorIds() const;
    std::vector<TensorId> cleanTensorIds() const;
    std::size_t dirtyResidentBytes(Residency tier) const;
    std::size_t cleanResidentBytes(Residency tier) const;
    bool ensureRAM(TensorId id);
    bool ensureVRAM(TensorId id);
    bool ensureNVMe(TensorId id);
    std::size_t tensorCount() const;
    std::size_t totalTensorBytes() const;
    std::size_t largestTensorBytes() const;
    TensorId largestTensor() const;
    std::size_t cpuResidentCount() const;
    std::size_t gpuResidentCount() const;
    std::size_t nvmeResidentCount() const;
    std::size_t storageBackedCount() const;
    std::size_t dirtyCount() const;
    bool storageReady() const;
    std::uint64_t storageSize() const;
    bool validateBudgets() const;
    bool validateTensor(TensorId id) const;
    bool validateStorageRange(TensorId id) const;
    RuntimeStats recomputeStats() const;
    bool reloadStorageBacked(TensorId id);
    std::size_t reloadStorageBacked(const std::vector<TensorId>& ids);
    bool downloadDevice(TensorId id);
    bool uploadDevice(TensorId id);
    bool hasDeviceBuffer(TensorId id) const;
    std::size_t deviceBufferSize(TensorId id) const;
    bool flushDevice(TensorId id);
    bool loadTensor(TensorId id);
    bool releaseDevice(TensorId id);
    std::size_t evictUntilRamPressure(double threshold);
    std::size_t evictUntilVramPressure(double threshold);
    TensorId leastRecentlyUsed(Residency tier) const;
    bool evictLeastRecentlyUsed(Residency tier);
    std::vector<TensorId> lruOrder(Residency tier) const;
    std::uint64_t touchClock() const;
    bool setRamBudget(std::size_t bytes);
    bool setVramBudget(std::size_t bytes);
    std::size_t ramBudget() const;
    std::size_t vramBudget() const;
    bool canFitRAM(std::size_t bytes) const;
    bool canFitVRAM(std::size_t bytes) const;
    bool reserveRAM(std::size_t bytes) const;
    bool reserveVRAM(std::size_t bytes) const;
    bool admitWindow(const std::vector<TensorId>& ids, Backend backend) const;
    std::size_t windowBytes(const std::vector<TensorId>& ids) const;
    std::size_t spillCleanToNVMe(std::size_t targetBytes);
    std::size_t demoteGPUToRAM(std::size_t targetBytes);
    std::size_t restoreAllFromNVMe();
    std::size_t promoteManyToGPU(const std::vector<TensorId>& ids);
    std::size_t demoteManyToRAM(const std::vector<TensorId>& ids);
    bool patchExists(PatchId id) const;
    bool patchEnabled(PatchId id) const;
    std::size_t patchSize(PatchId id) const;
    TensorId patchTensor(PatchId id) const;
    std::size_t patchCount() const;
    bool clearPatches();
    bool removeTensor(TensorId id);
    bool evictAll();
    bool evictResidency(Residency tier);
    std::vector<TensorId> residentTensorIds(Residency tier) const;
    std::size_t residentBytes(Residency tier) const;
    bool setStorageBacking(TensorId id, std::uint64_t offset);
    bool isStorageBacked(TensorId id) const;
    std::uint64_t storageOffset(TensorId id) const;
    bool markClean(TensorId id);
    bool flushDirty(TensorId id);
    std::size_t flushAllDirty();
    bool isDirty(TensorId id) const;
    std::uint64_t lastTouch(TensorId id) const;
    bool touch(TensorId id);
    bool inspect(TensorId id, std::vector<std::uint8_t>& output) const;
    bool inspectRange(TensorId id, std::uint64_t offset, std::size_t size, std::vector<std::uint8_t>& output) const;
    bool overwrite(TensorId id, std::uint64_t offset, const void* data, std::size_t size);
    bool reapplyPatches(TensorId id);
    bool setPatchEnabled(PatchId id, bool enabled);
    bool removePatch(PatchId id);
    PatchId installPatch(const PatchRequest& request);
    Residency residency(TensorId id) const;
    std::size_t ramUsed() const;
    std::size_t vramUsed() const;

    // Chamber (SM0-DSP) integration
    ChamberResult evaluateChamber(const float* hidden_state, size_t dim);
    FormulaRoute routePrimitive(uint64_t context_hash);

    // Plasma Governor (thermal safety) integration
    void updateThermalState(const ThermalState& state);
    float currentThrottle() const;
    bool isEmergencyStopped() const;

private:
    std::shared_ptr<OutOfCoreRuntime> runtime_;
    std::shared_ptr<ExecutionBackend> cpuBackend_;
    std::shared_ptr<ExecutionBackend> gpuBackend_;
    std::shared_ptr<Storage> storage_;
    std::unique_ptr<Chamber> chamber_;
    std::unique_ptr<PlasmaGovernor> governor_;
    Config config_;
    bool initialized_ = false;
    mutable std::mutex mutex_;
};

} // namespace rawrxd
