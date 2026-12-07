// ============================================================================
// SovereignOutOfCoreRuntime.cpp — The Dragon Lore Scope
// Dual-backend (CPU/GPU), deterministic routing, tokamak plasma confinement
// ============================================================================

#include "SovereignOutOfCoreRuntime.hpp"
#include "Chamber.hpp"
#include "ToroidalKVCache.hpp"
#include "PlasmaGovernor.hpp"
#include "GGMLBackend.hpp"
#include <stdexcept>
#include <chrono>

namespace rawrxd {

// ============================================================================
// SovereignOutOfCoreRuntime — The kennyS Scope
// ============================================================================
SovereignOutOfCoreRuntime::SovereignOutOfCoreRuntime(const Config& config)
    : config_(config)
{
    auto dummyStorage = std::make_shared<FileStorage>("");
    runtime_ = std::make_shared<OutOfCoreRuntime>(
        dummyStorage, config.ramBudgetBytes, config.vramBudgetBytes);

    // Default CPU backend
    cpuBackend_ = std::make_shared<CPUBackend>();
    runtime_->setBackend(cpuBackend_);

    // Initialize chamber (SM0-DSP mirror)
    chamber_ = std::make_unique<Chamber>();

    // Initialize plasma governor (thermal safety)
    governor_ = std::make_unique<PlasmaGovernor>();

    initialized_ = true;
}

SovereignOutOfCoreRuntime::~SovereignOutOfCoreRuntime() = default;

bool SovereignOutOfCoreRuntime::openModelFile(const std::string& path) {
    auto storage = std::make_shared<FileStorage>(path);
    if (!storage->valid()) return false;
    return attachStorage(storage);
}

bool SovereignOutOfCoreRuntime::attachStorage(std::shared_ptr<Storage> storage) {
    if (!storage) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    storage_ = storage;
    runtime_->setBackend(cpuBackend_);  // Reset to CPU while loading
    initialized_ = true;
    return true;
}

bool SovereignOutOfCoreRuntime::storageReady() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return storage_ != nullptr;
}

void SovereignOutOfCoreRuntime::setCPUBackend(std::shared_ptr<ExecutionBackend> backend) {
    if (!backend) throw std::invalid_argument("CPU backend is null");
    std::lock_guard<std::mutex> lock(mutex_);
    cpuBackend_ = backend;
    if (!hasGPUBackend()) {
        runtime_->setBackend(cpuBackend_);
    }
}

void SovereignOutOfCoreRuntime::setGPUBackend(std::shared_ptr<ExecutionBackend> backend) {
    if (!backend) throw std::invalid_argument("GPU backend is null");
    std::lock_guard<std::mutex> lock(mutex_);
    gpuBackend_ = backend;
    if (config_.enableGPU) {
        runtime_->setBackend(gpuBackend_);
    }
}

bool SovereignOutOfCoreRuntime::hasCPUBackend() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return cpuBackend_ != nullptr;
}

bool SovereignOutOfCoreRuntime::hasGPUBackend() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return gpuBackend_ != nullptr;
}

bool SovereignOutOfCoreRuntime::registerTensor(const TensorDescriptor& descriptor) {
    std::lock_guard<std::mutex> lock(mutex_);
    runtime_->registerTensor(descriptor);
    return true;
}

bool SovereignOutOfCoreRuntime::registerTensors(const std::vector<TensorDescriptor>& tensors) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& td : tensors) {
        runtime_->registerTensor(td);
    }
    return true;
}

bool SovereignOutOfCoreRuntime::containsTensor(TensorId id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->hasTensor(id);
}

std::size_t SovereignOutOfCoreRuntime::tensorCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->stats().tensorCount;
}

ResidencyLease SovereignOutOfCoreRuntime::acquireCPU(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!cpuBackend_) throw std::runtime_error("CPU backend not set");
    runtime_->setBackend(cpuBackend_);
    return runtime_->acquire(id, Backend::CPU);
}

ResidencyLease SovereignOutOfCoreRuntime::acquireGPU(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!gpuBackend_) throw std::runtime_error("GPU backend not set");
    runtime_->setBackend(gpuBackend_);
    return runtime_->acquire(id, Backend::GPU);
}

bool SovereignOutOfCoreRuntime::executeCPU(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!cpuBackend_) return false;
    runtime_->setBackend(cpuBackend_);
    return runtime_->execute(id);
}

bool SovereignOutOfCoreRuntime::executeGPU(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!gpuBackend_) return false;
    runtime_->setBackend(gpuBackend_);
    return runtime_->execute(id);
}

bool SovereignOutOfCoreRuntime::inspect(TensorId id, std::vector<std::uint8_t>& output) {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->inspect(id, output);
}

bool SovereignOutOfCoreRuntime::inspectRange(TensorId id, std::uint64_t offset, std::size_t size, std::vector<std::uint8_t>& output) {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->inspectRange(id, offset, size, output);
}

bool SovereignOutOfCoreRuntime::overwrite(TensorId id, std::uint64_t offset, const void* data, std::size_t size) {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->overwrite(id, offset, data, size);
}

PatchId SovereignOutOfCoreRuntime::installPatch(const PatchRequest& request) {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->installPatch(request.tensor, request.kind, request.offset, request.data, request.size);
}

bool SovereignOutOfCoreRuntime::removePatch(PatchId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->removePatch(id);
}

bool SovereignOutOfCoreRuntime::enablePatch(PatchId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->setPatchEnabled(id, true);
}

bool SovereignOutOfCoreRuntime::disablePatch(PatchId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->setPatchEnabled(id, false);
}

bool SovereignOutOfCoreRuntime::reapplyPatches(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->reapplyPatches(id);
}

Residency SovereignOutOfCoreRuntime::residency(TensorId id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->residency(id);
}

bool SovereignOutOfCoreRuntime::evict(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->evict(id);
}

bool SovereignOutOfCoreRuntime::reload(TensorId id, Backend backend) {
    std::lock_guard<std::mutex> lock(mutex_);
    // Force reload by evicting then acquiring
    runtime_->evict(id);
    runtime_->acquire(id, backend);
    return true;
}

RuntimeStats SovereignOutOfCoreRuntime::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->stats();
}

void SovereignOutOfCoreRuntime::resetStats() {
    std::lock_guard<std::mutex> lock(mutex_);
    runtime_->clearStats();
}

std::size_t SovereignOutOfCoreRuntime::ramUsed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->ramUsed();
}

std::size_t SovereignOutOfCoreRuntime::vramUsed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return runtime_->vramUsed();
}

SovereignOutOfCoreRuntime::Config SovereignOutOfCoreRuntime::config() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return config_;
}

bool SovereignOutOfCoreRuntime::initialized() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return initialized_;
}

std::size_t SovereignOutOfCoreRuntime::tensorSize(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->tensorSize(id);}
std::size_t SovereignOutOfCoreRuntime::patchCount()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->patchCount();}
bool SovereignOutOfCoreRuntime::canFitRAM(std::size_t b)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->canFitRAM(b);}
bool SovereignOutOfCoreRuntime::canFitVRAM(std::size_t b)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->canFitVRAM(b);}
std::vector<TensorId> SovereignOutOfCoreRuntime::tensorIds()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->tensorIds();}
bool SovereignOutOfCoreRuntime::removeTensor(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->removeTensor(id);}
bool SovereignOutOfCoreRuntime::clearPatches(){std::lock_guard<std::mutex>l(mutex_);return runtime_->clearPatches();}
bool SovereignOutOfCoreRuntime::patchExists(PatchId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->patchExists(id);}
bool SovereignOutOfCoreRuntime::loadFromStorage(TensorId id,std::uint64_t off){std::lock_guard<std::mutex>l(mutex_);return runtime_->loadFromStorage(id,off);}
bool SovereignOutOfCoreRuntime::promoteToGPU(TensorId id){std::lock_guard<std::mutex>l(mutex_);if(!gpuBackend_)return false;runtime_->setBackend(gpuBackend_);return runtime_->promoteToGPU(id);}
bool SovereignOutOfCoreRuntime::demoteToRAM(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->demoteToRAM(id);}
bool SovereignOutOfCoreRuntime::validateAccounting()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->validateAccounting();}

double SovereignOutOfCoreRuntime::ramPressure()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->ramPressure();}
double SovereignOutOfCoreRuntime::vramPressure()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->vramPressure();}
bool SovereignOutOfCoreRuntime::applyPressurePolicy(double r,double v){std::lock_guard<std::mutex>l(mutex_);return runtime_->applyPressurePolicy(r,v);}
bool SovereignOutOfCoreRuntime::beginStep(TensorId id,Backend b,std::size_t n){std::lock_guard<std::mutex>l(mutex_);if(b==Backend::GPU&&gpuBackend_)runtime_->setBackend(gpuBackend_);else if(cpuBackend_)runtime_->setBackend(cpuBackend_);return runtime_->beginStep(id,b,n);}
bool SovereignOutOfCoreRuntime::endStep(TensorId id,Residency r){std::lock_guard<std::mutex>l(mutex_);return runtime_->endStep(id,r);}
std::size_t SovereignOutOfCoreRuntime::runSequential(const std::vector<TensorId>&ids,Backend b,std::size_t n,Residency r){std::lock_guard<std::mutex>l(mutex_);if(b==Backend::GPU&&gpuBackend_)runtime_->setBackend(gpuBackend_);else if(cpuBackend_)runtime_->setBackend(cpuBackend_);return runtime_->runSequential(ids,b,n,r);}
bool SovereignOutOfCoreRuntime::pin(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->pin(id);}
bool SovereignOutOfCoreRuntime::unpin(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->unpin(id);}
bool SovereignOutOfCoreRuntime::isPinned(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->isPinned(id);}
std::size_t SovereignOutOfCoreRuntime::pinnedCount()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->pinnedCount();}
std::size_t SovereignOutOfCoreRuntime::pinnedBytes()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->pinnedBytes();}
bool SovereignOutOfCoreRuntime::setPressureTargets(double r,double v){std::lock_guard<std::mutex>l(mutex_);return runtime_->setPressureTargets(r,v);}
std::size_t SovereignOutOfCoreRuntime::enforcePressureTargets(){std::lock_guard<std::mutex>l(mutex_);return runtime_->enforcePressureTargets();}
bool SovereignOutOfCoreRuntime::automaticEviction()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->automaticEviction();}
void SovereignOutOfCoreRuntime::setAutomaticEviction(bool e){std::lock_guard<std::mutex>l(mutex_);runtime_->setAutomaticEviction(e);}

std::size_t SovereignOutOfCoreRuntime::freeRAMBytes()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->freeRAMBytes();}
std::size_t SovereignOutOfCoreRuntime::freeVRAMBytes()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->freeVRAMBytes();}
bool SovereignOutOfCoreRuntime::admit(TensorId id,Backend b)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->admit(id,b);}
bool SovereignOutOfCoreRuntime::prefetchNext(TensorId id,Backend b){std::lock_guard<std::mutex>l(mutex_);return runtime_->prefetchNext(id,b);}
std::size_t SovereignOutOfCoreRuntime::prefetchAfter(TensorId id,std::size_t n,Backend b){std::lock_guard<std::mutex>l(mutex_);return runtime_->prefetchAfter(id,n,b);}
TensorId SovereignOutOfCoreRuntime::nextTensor(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->nextTensor(id);}
TensorId SovereignOutOfCoreRuntime::previousTensor(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->previousTensor(id);}
std::vector<TensorId> SovereignOutOfCoreRuntime::orderedTensorIds()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->orderedTensorIds();}
std::vector<TensorId> SovereignOutOfCoreRuntime::dirtyTensorIds()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->dirtyTensorIds();}
std::vector<TensorId> SovereignOutOfCoreRuntime::cleanTensorIds()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->cleanTensorIds();}
std::size_t SovereignOutOfCoreRuntime::dirtyResidentBytes(Residency r)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->dirtyResidentBytes(r);}
std::size_t SovereignOutOfCoreRuntime::cleanResidentBytes(Residency r)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->cleanResidentBytes(r);}
bool SovereignOutOfCoreRuntime::ensureRAM(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->ensureRAM(id);}
bool SovereignOutOfCoreRuntime::ensureVRAM(TensorId id){std::lock_guard<std::mutex>l(mutex_);if(gpuBackend_)runtime_->setBackend(gpuBackend_);return runtime_->ensureVRAM(id);}
bool SovereignOutOfCoreRuntime::ensureNVMe(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->ensureNVMe(id);}

std::size_t SovereignOutOfCoreRuntime::tensorCount()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->tensorCount();}
std::size_t SovereignOutOfCoreRuntime::totalTensorBytes()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->totalTensorBytes();}
std::size_t SovereignOutOfCoreRuntime::largestTensorBytes()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->largestTensorBytes();}
TensorId SovereignOutOfCoreRuntime::largestTensor()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->largestTensor();}
std::size_t SovereignOutOfCoreRuntime::cpuResidentCount()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->cpuResidentCount();}
std::size_t SovereignOutOfCoreRuntime::gpuResidentCount()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->gpuResidentCount();}
std::size_t SovereignOutOfCoreRuntime::nvmeResidentCount()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->nvmeResidentCount();}
std::size_t SovereignOutOfCoreRuntime::storageBackedCount()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->storageBackedCount();}
std::size_t SovereignOutOfCoreRuntime::dirtyCount()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->dirtyCount();}
bool SovereignOutOfCoreRuntime::storageReady()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->storageReady();}
std::uint64_t SovereignOutOfCoreRuntime::storageSize()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->storageSize();}
bool SovereignOutOfCoreRuntime::validateBudgets()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->validateBudgets();}
bool SovereignOutOfCoreRuntime::validateTensor(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->validateTensor(id);}
bool SovereignOutOfCoreRuntime::validateStorageRange(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->validateStorageRange(id);}
RuntimeStats SovereignOutOfCoreRuntime::recomputeStats()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->recomputeStats();}

bool SovereignOutOfCoreRuntime::reloadStorageBacked(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->reloadStorageBacked(id);}
std::size_t SovereignOutOfCoreRuntime::reloadStorageBacked(const std::vector<TensorId>&ids){std::lock_guard<std::mutex>l(mutex_);return runtime_->reloadStorageBacked(ids);}
bool SovereignOutOfCoreRuntime::downloadDevice(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->downloadDevice(id);}
bool SovereignOutOfCoreRuntime::uploadDevice(TensorId id){std::lock_guard<std::mutex>l(mutex_);if(gpuBackend_)runtime_->setBackend(gpuBackend_);return runtime_->uploadDevice(id);}
bool SovereignOutOfCoreRuntime::hasDeviceBuffer(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->hasDeviceBuffer(id);}
std::size_t SovereignOutOfCoreRuntime::deviceBufferSize(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->deviceBufferSize(id);}
bool SovereignOutOfCoreRuntime::flushDevice(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->flushDevice(id);}
bool SovereignOutOfCoreRuntime::loadTensor(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->loadTensor(id);}
bool SovereignOutOfCoreRuntime::releaseDevice(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->releaseDevice(id);}
std::size_t SovereignOutOfCoreRuntime::evictUntilRamPressure(double t){std::lock_guard<std::mutex>l(mutex_);return runtime_->evictUntilRamPressure(t);}
std::size_t SovereignOutOfCoreRuntime::evictUntilVramPressure(double t){std::lock_guard<std::mutex>l(mutex_);return runtime_->evictUntilVramPressure(t);}
TensorId SovereignOutOfCoreRuntime::leastRecentlyUsed(Residency r)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->leastRecentlyUsed(r);}
bool SovereignOutOfCoreRuntime::evictLeastRecentlyUsed(Residency r){std::lock_guard<std::mutex>l(mutex_);return runtime_->evictLeastRecentlyUsed(r);}
std::vector<TensorId> SovereignOutOfCoreRuntime::lruOrder(Residency r)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->lruOrder(r);}
std::uint64_t SovereignOutOfCoreRuntime::touchClock()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->touchClock();}

bool SovereignOutOfCoreRuntime::setRamBudget(std::size_t b){std::lock_guard<std::mutex>l(mutex_);return runtime_->setRamBudget(b);}
bool SovereignOutOfCoreRuntime::setVramBudget(std::size_t b){std::lock_guard<std::mutex>l(mutex_);return runtime_->setVramBudget(b);}
std::size_t SovereignOutOfCoreRuntime::ramBudget()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->ramBudget();}
std::size_t SovereignOutOfCoreRuntime::vramBudget()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->vramBudget();}
bool SovereignOutOfCoreRuntime::canFitRAM(std::size_t b)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->canFitRAM(b);}
bool SovereignOutOfCoreRuntime::canFitVRAM(std::size_t b)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->canFitVRAM(b);}
bool SovereignOutOfCoreRuntime::reserveRAM(std::size_t b)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->reserveRAM(b);}
bool SovereignOutOfCoreRuntime::reserveVRAM(std::size_t b)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->reserveVRAM(b);}
bool SovereignOutOfCoreRuntime::admitWindow(const std::vector<TensorId>&ids,Backend b)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->admitWindow(ids,b);}
std::size_t SovereignOutOfCoreRuntime::windowBytes(const std::vector<TensorId>&ids)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->windowBytes(ids);}
std::size_t SovereignOutOfCoreRuntime::spillCleanToNVMe(std::size_t b){std::lock_guard<std::mutex>l(mutex_);return runtime_->spillCleanToNVMe(b);}
std::size_t SovereignOutOfCoreRuntime::demoteGPUToRAM(std::size_t b){std::lock_guard<std::mutex>l(mutex_);return runtime_->demoteGPUToRAM(b);}
std::size_t SovereignOutOfCoreRuntime::restoreAllFromNVMe(){std::lock_guard<std::mutex>l(mutex_);return runtime_->restoreAllFromNVMe();}
std::size_t SovereignOutOfCoreRuntime::promoteManyToGPU(const std::vector<TensorId>&ids){std::lock_guard<std::mutex>l(mutex_);if(gpuBackend_)runtime_->setBackend(gpuBackend_);return runtime_->promoteManyToGPU(ids);}
std::size_t SovereignOutOfCoreRuntime::demoteManyToRAM(const std::vector<TensorId>&ids){std::lock_guard<std::mutex>l(mutex_);return runtime_->demoteManyToRAM(ids);}


bool SovereignOutOfCoreRuntime::patchExists(PatchId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->patchExists(id);}
bool SovereignOutOfCoreRuntime::patchEnabled(PatchId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->patchEnabled(id);}
std::size_t SovereignOutOfCoreRuntime::patchSize(PatchId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->patchSize(id);}
TensorId SovereignOutOfCoreRuntime::patchTensor(PatchId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->patchTensor(id);}
std::size_t SovereignOutOfCoreRuntime::patchCount()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->patchCount();}
bool SovereignOutOfCoreRuntime::clearPatches(){std::lock_guard<std::mutex>l(mutex_);return runtime_->clearPatches();}
bool SovereignOutOfCoreRuntime::removeTensor(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->removeTensor(id);}

bool SovereignOutOfCoreRuntime::evictAll(){std::lock_guard<std::mutex>l(mutex_);return runtime_->evictAll();}
bool SovereignOutOfCoreRuntime::evictResidency(Residency r){std::lock_guard<std::mutex>l(mutex_);return runtime_->evictResidency(r);}
std::vector<TensorId> SovereignOutOfCoreRuntime::residentTensorIds(Residency r)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->residentTensorIds(r);}
std::size_t SovereignOutOfCoreRuntime::residentBytes(Residency r)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->residentBytes(r);}
bool SovereignOutOfCoreRuntime::setStorageBacking(TensorId id,std::uint64_t off){std::lock_guard<std::mutex>l(mutex_);return runtime_->setStorageBacking(id,off);}
bool SovereignOutOfCoreRuntime::isStorageBacked(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->isStorageBacked(id);}
std::uint64_t SovereignOutOfCoreRuntime::storageOffset(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->storageOffset(id);}
bool SovereignOutOfCoreRuntime::markClean(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->markClean(id);}

bool SovereignOutOfCoreRuntime::flushDirty(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->flushDirty(id);}
std::size_t SovereignOutOfCoreRuntime::flushAllDirty(){std::lock_guard<std::mutex>l(mutex_);return runtime_->flushAllDirty();}
bool SovereignOutOfCoreRuntime::isDirty(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->isDirty(id);}
std::uint64_t SovereignOutOfCoreRuntime::lastTouch(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->lastTouch(id);}
bool SovereignOutOfCoreRuntime::touch(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->touch(id);}
bool SovereignOutOfCoreRuntime::inspect(TensorId id,std::vector<std::uint8_t>&o)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->inspect(id,o);}
bool SovereignOutOfCoreRuntime::inspectRange(TensorId id,std::uint64_t off,std::size_t n,std::vector<std::uint8_t>&o)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->inspectRange(id,off,n,o);}
bool SovereignOutOfCoreRuntime::overwrite(TensorId id,std::uint64_t off,const void*d,std::size_t n){std::lock_guard<std::mutex>l(mutex_);return runtime_->overwrite(id,off,d,n);}
bool SovereignOutOfCoreRuntime::reapplyPatches(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->reapplyPatches(id);}
bool SovereignOutOfCoreRuntime::setPatchEnabled(PatchId id,bool e){std::lock_guard<std::mutex>l(mutex_);return runtime_->setPatchEnabled(id,e);}
bool SovereignOutOfCoreRuntime::removePatch(PatchId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->removePatch(id);}
PatchId SovereignOutOfCoreRuntime::installPatch(const PatchRequest&r){std::lock_guard<std::mutex>l(mutex_);return runtime_->installPatch(r);}
Residency SovereignOutOfCoreRuntime::residency(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->residency(id);}
std::size_t SovereignOutOfCoreRuntime::ramUsed()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->ramUsed();}
std::size_t SovereignOutOfCoreRuntime::vramUsed()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->vramUsed();}

bool SovereignOutOfCoreRuntime::syncDeviceToRAM(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->syncDeviceToRAM(id);}
bool SovereignOutOfCoreRuntime::syncRAMToDevice(TensorId id){std::lock_guard<std::mutex>l(mutex_);if(gpuBackend_)runtime_->setBackend(gpuBackend_);return runtime_->syncRAMToDevice(id);}
bool SovereignOutOfCoreRuntime::syncDeviceToStorage(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->syncDeviceToStorage(id);}
bool SovereignOutOfCoreRuntime::syncStorageToDevice(TensorId id){std::lock_guard<std::mutex>l(mutex_);if(gpuBackend_)runtime_->setBackend(gpuBackend_);return runtime_->syncStorageToDevice(id);}
bool SovereignOutOfCoreRuntime::persistBeforeEvict(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->persistBeforeEvict(id);}
bool SovereignOutOfCoreRuntime::safeEvict(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->safeEvict(id);}
std::size_t SovereignOutOfCoreRuntime::safeEvictResidency(Residency r){std::lock_guard<std::mutex>l(mutex_);return runtime_->safeEvictResidency(r);}
std::size_t SovereignOutOfCoreRuntime::safeEvictAll(){std::lock_guard<std::mutex>l(mutex_);return runtime_->safeEvictAll();}
bool SovereignOutOfCoreRuntime::invalidateDevice(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->invalidateDevice(id);}
bool SovereignOutOfCoreRuntime::patchAndSync(TensorId id){std::lock_guard<std::mutex>l(mutex_);if(gpuBackend_)runtime_->setBackend(gpuBackend_);return runtime_->patchAndSync(id);}
std::size_t SovereignOutOfCoreRuntime::patchAndSyncAll(){std::lock_guard<std::mutex>l(mutex_);if(gpuBackend_)runtime_->setBackend(gpuBackend_);return runtime_->patchAndSyncAll();}
bool SovereignOutOfCoreRuntime::reloadAndPatch(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->reloadAndPatch(id);}
std::size_t SovereignOutOfCoreRuntime::reloadAndPatchAll(){std::lock_guard<std::mutex>l(mutex_);return runtime_->reloadAndPatchAll();}
bool SovereignOutOfCoreRuntime::coherent(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->coherent(id);}
std::size_t SovereignOutOfCoreRuntime::coherentCount()const{std::lock_guard<std::mutex>l(mutex_);return runtime_->coherentCount();}

bool SovereignOutOfCoreRuntime::flushDirtyWindow(const std::vector<TensorId>&v){std::lock_guard<std::mutex>l(mutex_);return runtime_->flushDirtyWindow(v);}
std::size_t SovereignOutOfCoreRuntime::flushDirtyResidency(Residency r){std::lock_guard<std::mutex>l(mutex_);return runtime_->flushDirtyResidency(r);}
bool SovereignOutOfCoreRuntime::persistAndDemote(TensorId id,Residency r){std::lock_guard<std::mutex>l(mutex_);return runtime_->persistAndDemote(id,r);}
bool SovereignOutOfCoreRuntime::flushAndEvict(TensorId id){std::lock_guard<std::mutex>l(mutex_);return runtime_->flushAndEvict(id);}
std::size_t SovereignOutOfCoreRuntime::flushAndEvictMany(const std::vector<TensorId>&v){std::lock_guard<std::mutex>l(mutex_);return runtime_->flushAndEvictMany(v);}
std::size_t SovereignOutOfCoreRuntime::reclaimRAM(std::size_t n){std::lock_guard<std::mutex>l(mutex_);return runtime_->reclaimRAM(n);}
std::size_t SovereignOutOfCoreRuntime::reclaimVRAM(std::size_t n){std::lock_guard<std::mutex>l(mutex_);return runtime_->reclaimVRAM(n);}
bool SovereignOutOfCoreRuntime::ensureBudgetFor(TensorId id,Backend b){std::lock_guard<std::mutex>l(mutex_);return runtime_->ensureBudgetFor(id,b);}
bool SovereignOutOfCoreRuntime::ensureWindowBudget(const std::vector<TensorId>&v,Backend b){std::lock_guard<std::mutex>l(mutex_);return runtime_->ensureWindowBudget(v,b);}
bool SovereignOutOfCoreRuntime::canPersist(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->canPersist(id);}
bool SovereignOutOfCoreRuntime::canEvictSafely(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->canEvictSafely(id);}
std::size_t SovereignOutOfCoreRuntime::evictableBytes(Residency r)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->evictableBytes(r);}
std::size_t SovereignOutOfCoreRuntime::dirtyEvictableBytes(Residency r)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->dirtyEvictableBytes(r);}
std::size_t SovereignOutOfCoreRuntime::cleanEvictableBytes(Residency r)const{std::lock_guard<std::mutex>l(mutex_);return runtime_->cleanEvictableBytes(r);}
bool SovereignOutOfCoreRuntime::quiesce(){std::lock_guard<std::mutex>l(mutex_);return runtime_->quiesce();}

// ============================================================================
// Chamber integration — SM0-DSP clash detection
// ============================================================================
ChamberResult SovereignOutOfCoreRuntime::evaluateChamber(const float* hidden_state, size_t dim) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!chamber_) return ChamberResult::CLASH;
    return chamber_->evaluate(hidden_state, dim);
}

FormulaRoute SovereignOutOfCoreRuntime::routePrimitive(uint64_t context_hash) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!chamber_) return FormulaRoute{};
    return chamber_->routePrimitive(context_hash);
}

// ============================================================================
// Plasma Governor integration — thermal safety
// ============================================================================
void SovereignOutOfCoreRuntime::updateThermalState(const ThermalState& state) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (governor_) {
        governor_->updateThermalState(state);
    }
}

float SovereignOutOfCoreRuntime::currentThrottle() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!governor_) return 0.0f;
    return governor_->currentThrottle();
}

bool SovereignOutOfCoreRuntime::isEmergencyStopped() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!governor_) return false;
    return governor_->isEmergencyStopped();
}

} // namespace rawrxd
