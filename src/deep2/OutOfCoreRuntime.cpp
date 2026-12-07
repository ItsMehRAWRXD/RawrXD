// ============================================================================
// OutOfCoreRuntime.cpp — Real implementation of OutOfCoreRuntime
// Replaces inline stub methods with working tensor/patch management.
// ============================================================================

#include "OutOfCoreRuntime.hpp"
#include <algorithm>
#include <cstring>

namespace rawrxd {

OutOfCoreRuntime::OutOfCoreRuntime(std::shared_ptr<Storage> storage,
                                   size_t ramBudgetBytes,
                                   size_t vramBudgetBytes)
    : storage_(std::move(storage)),
      backend_(nullptr),
      ramBudgetBytes_(ramBudgetBytes),
      vramBudgetBytes_(vramBudgetBytes) {}

OutOfCoreRuntime::~OutOfCoreRuntime() = default;

void OutOfCoreRuntime::setBackend(std::shared_ptr<ExecutionBackend> backend) {
    std::lock_guard<std::mutex> lock(mutex_);
    backend_ = std::move(backend);
}

void OutOfCoreRuntime::registerTensor(const TensorDescriptor& descriptor) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!descriptor.size || descriptor.name.empty() || !fitsRamLocked(descriptor.size) || nextTensorId_ == 0) return;
    TensorId id = nextTensorId_;
    TensorEntry entry;
    entry.descriptor = descriptor;
    entry.descriptor.id = id;
    entry.residency = Residency::RAM;
    if (!tensors_.emplace(id, std::move(entry)).second) return;
    ++nextTensorId_;
    ramUsed_ += descriptor.size;
}

bool OutOfCoreRuntime::hasTensor(TensorId id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return tensors_.find(id) != tensors_.end();
}

ResidencyLease OutOfCoreRuntime::acquire(TensorId id, Backend backend) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = tensors_.find(id);
    if (it == tensors_.end()) {
        return ResidencyLease{};
    }
    if (backend != Backend::CPU || it->second.data.empty() ||
        it->second.data.size() != it->second.descriptor.size) return ResidencyLease{};
    it->second.residency = Residency::RAM;
    return ResidencyLease{id};
}

bool OutOfCoreRuntime::execute(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = tensors_.find(id);
    if (it == tensors_.end()) {
        return false;
    }
    if (!backend_ || it->second.data.size() != it->second.descriptor.size || it->second.data.empty()) return false;
    std::shared_ptr<ExecutionBuffer> buffer;
    try { buffer=backend_->upload(it->second.data.data(), it->second.data.size()); }
    catch (...) { return false; }
    if (!buffer) return false;
    bool ok=false;
    try { ok=backend_->execute(it->second.descriptor, buffer); }
    catch (...) { ok=false; }
    try { backend_->release(buffer); } catch (...) { return false; }
    return ok;
}

PatchId OutOfCoreRuntime::installPatch(const PatchRequest& request) {
    return installPatch(request.tensor, request.kind, request.offset,
                        request.data, request.size);
}

PatchId OutOfCoreRuntime::installPatch(TensorId tensor, PatchKind kind,
                                       uint64_t offset,
                                       const void* data, size_t size) {
    std::lock_guard<std::mutex> lock(mutex_);

    const auto target = tensors_.find(tensor);
    if (target == tensors_.end() || !data || !size || kind != PatchKind::Replace || nextPatchId_ == 0 ||
        offset > target->second.descriptor.size || size > target->second.descriptor.size - offset) return 0;
    // A partial write cannot initialize unknown tensor bytes.
    if (target->second.data.size() != target->second.descriptor.size &&
        (offset != 0 || size != target->second.descriptor.size)) return 0;
    if(!fitsRamLocked(size))return 0;
    PatchEntry entry;
    entry.id = nextPatchId_;
    entry.tensor = tensor;
    entry.kind = kind;
    entry.offset = offset;
    try {
        entry.data.assign(static_cast<const uint8_t*>(data),
                          static_cast<const uint8_t*>(data) + size);
    } catch (...) { return 0; }
    entry.enabled = true;
    const auto id=entry.id;
    decltype(patches_)::iterator insertedIt;
    try {
        const auto inserted=patches_.emplace(id,std::move(entry));
        if(!inserted.second)return 0;
        insertedIt=inserted.first;
    } catch (...) { return 0; }
    // Apply patch to tensor data if present
    auto tit = tensors_.find(tensor);
    if (tit != tensors_.end()) {
        auto& tdata = tit->second.data;
        if (offset + size > tdata.size()) {
            try { tdata.resize(offset + size); } catch (...) { patches_.erase(id);return 0; }
        }
        if (data && size > 0) {
            // The caller's source can alias the tensor being resized above.
            // Copy from the stable patch-owned bytes, not from a dangling view.
            std::memcpy(tdata.data() + offset, insertedIt->second.data.data(), size);
        }
    }

    ++nextPatchId_;
    return id;
}

bool OutOfCoreRuntime::removePatch(PatchId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it=patches_.find(id);if(it==patches_.end())return false;
    auto t=tensors_.find(it->second.tensor);
    // Without immutable source bytes, removing an applied patch would leave
    // modified tensor data behind while falsely reporting a successful undo.
    if(t==tensors_.end()||!t->second.fileBacked)return false;
    const auto tensor=it->second.tensor;
    const bool previous=it->second.enabled;
    it->second.enabled=false;
    // Keep the patch allocation charged until replay has succeeded.
    try { if(restoreFileTensorLocked(tensor)){patches_.erase(it);return true;} } catch (...) {}
    it->second.enabled=previous;return false;
}

bool OutOfCoreRuntime::setPatchEnabled(PatchId id, bool enabled) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = patches_.find(id);
    if (it == patches_.end()) {
        return false;
    }
    if(it->second.enabled==enabled)return true;
    const auto tensor=tensors_.find(it->second.tensor);
    if(tensor==tensors_.end()||!tensor->second.fileBacked)return false;
    const bool previous=it->second.enabled;
    it->second.enabled=enabled;
    try { if(restoreFileTensorLocked(tensor->first))return true; } catch (...) {}
    it->second.enabled=previous;return false;
}

bool OutOfCoreRuntime::reapplyPatches(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto tit = tensors_.find(id);
    if (tit == tensors_.end()) {
        return false;
    }
    if(tit->second.fileBacked) {
        try { return restoreFileTensorLocked(id); } catch (...) { return false; }
    }
    auto& tdata = tit->second.data;
    // No immutable base snapshot is stored by the legacy patch API.
    // Replaying onto zeroes silently destroys unpatched weights; reject
    // replay until an actual base source is available.
    if(tdata.size()!=tit->second.descriptor.size)return false;
    for(const auto& pair:patches_) if(pair.second.tensor==id&&!pair.second.enabled)return false;
    bool fullBase=false;
    for(const auto& pair:patches_) if(pair.second.tensor==id&&pair.second.enabled){
        fullBase=pair.second.offset==0&&pair.second.data.size()==tdata.size();break;
    }
    if(!fullBase)return false;
    for (const auto& [pid, pent] : patches_) {
        if (!pent.enabled || pent.tensor != id) continue;
        if (pent.offset + pent.data.size() > tdata.size()) {
            tdata.resize(pent.offset + pent.data.size());
        }
        std::memcpy(tdata.data() + pent.offset, pent.data.data(), pent.data.size());
    }
    return true;
}

Residency OutOfCoreRuntime::residency(TensorId id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = tensors_.find(id);
    if (it == tensors_.end()) {
        return Residency::None;
    }
    return it->second.residency;
}

bool OutOfCoreRuntime::evict(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = tensors_.find(id);
    if (it == tensors_.end()) {
        return false;
    }
    if (it->second.descriptor.size > ramUsed_) return false;
    ramUsed_ -= it->second.descriptor.size;
    for (auto p = patches_.begin(); p != patches_.end(); ) {
        if (p->second.tensor == id) p = patches_.erase(p); else ++p;
    }
    tensors_.erase(it);
    return true;
}

RuntimeStats OutOfCoreRuntime::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    RuntimeStats s;
    s.ramUsed = ramUsed_;
    s.vramUsed = vramUsed_;
    s.tensorCount = tensors_.size();
    return s;
}

void OutOfCoreRuntime::clearStats() {
    std::lock_guard<std::mutex> lock(mutex_);
    // These are live allocation gauges, not cumulative statistics.
    // Preserve them while tensors remain registered.
}

size_t OutOfCoreRuntime::ramUsed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return ramUsed_;
}

size_t OutOfCoreRuntime::vramUsed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return vramUsed_;
}

} // namespace rawrxd
