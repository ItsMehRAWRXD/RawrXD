// ============================================================================
// OutOfCoreRuntime.cpp — Real implementation of OutOfCoreRuntime
// Replaces inline stub methods with working tensor/patch management.
// ============================================================================

#include "OutOfCoreRuntime.hpp"
#include <algorithm>
#include <cstring>
#include <fstream>
#include <limits>

namespace rawrxd {

FileStorage::FileStorage(const std::string& path) : path_(path) {
    std::ifstream in(path_, std::ios::binary | std::ios::ate);
    if (!in) return;
    const auto end=in.tellg(); if(end<0) return; size_=static_cast<uint64_t>(end); valid_=true;
}
bool FileStorage::valid() const { return valid_; }
uint64_t FileStorage::size() const { return size_; }
bool FileStorage::read(uint64_t offset, void* destination, size_t bytes) {
    if(!valid_||!destination||offset>size_||bytes>size_-offset) return false;
    std::ifstream in(path_,std::ios::binary); if(!in) return false;
    in.seekg(static_cast<std::streamoff>(offset)); in.read(static_cast<char*>(destination),static_cast<std::streamsize>(bytes)); return in.good()||in.eof();
}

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
    TensorId id = descriptor.id ? descriptor.id : nextTensorId_++;
    if (tensors_.find(id) != tensors_.end()) return;
    nextTensorId_ = std::max(nextTensorId_, id + 1);
    TensorEntry entry; entry.descriptor=descriptor; entry.descriptor.id=id;
    entry.data.resize(descriptor.size); entry.residency=Residency::RAM;
    if (ramBudgetBytes_ && descriptor.size > ramBudgetBytes_ - std::min(ramUsed_,ramBudgetBytes_)) return;
    ramUsed_ += descriptor.size; tensors_[id]=std::move(entry);
}

bool OutOfCoreRuntime::hasTensor(TensorId id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return tensors_.find(id) != tensors_.end();
}

ResidencyLease OutOfCoreRuntime::acquire(TensorId id, Backend backend) {
    std::lock_guard<std::mutex> lock(mutex_); auto it=tensors_.find(id); if(it==tensors_.end()) return {};
    if(backend==Backend::GPU){ if(!backend_||backend_->type()!=Backend::GPU) return {}; auto b=backend_->upload(it->second.data.data(),it->second.data.size()); if(!b) return {}; if(vramBudgetBytes_&&b->size()>vramBudgetBytes_-std::min(vramUsed_,vramBudgetBytes_)) return {}; it->second.deviceBuffer=b; vramUsed_+=b->size(); it->second.residency=Residency::VRAM; }
    else it->second.residency=Residency::RAM; return ResidencyLease{id};
}

bool OutOfCoreRuntime::execute(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = tensors_.find(id);
    if (it == tensors_.end()) {
        return false;
    }
    if (backend_) {
        return backend_->execute(it->second.descriptor, nullptr);
    }
    return true;
}

bool OutOfCoreRuntime::inspect(TensorId id,std::vector<uint8_t>& output) const { std::lock_guard<std::mutex> lock(mutex_); auto it=tensors_.find(id); if(it==tensors_.end()) return false; output=it->second.data; return true; }
bool OutOfCoreRuntime::inspectRange(TensorId id,uint64_t off,size_t n,std::vector<uint8_t>& output) const { std::lock_guard<std::mutex> lock(mutex_); auto it=tensors_.find(id); if(it==tensors_.end()||off>it->second.data.size()||n>it->second.data.size()-off) return false; output.assign(it->second.data.begin()+off,it->second.data.begin()+off+n); return true; }
bool OutOfCoreRuntime::overwrite(TensorId id,uint64_t off,const void* data,size_t n){ if(!data&&n) return false; std::lock_guard<std::mutex> lock(mutex_); auto it=tensors_.find(id); if(it==tensors_.end()||off>it->second.data.size()||n>it->second.data.size()-off) return false; if(n) std::memcpy(it->second.data.data()+off,data,n); return true; }

PatchId OutOfCoreRuntime::installPatch(const PatchRequest& request) {
    return installPatch(request.tensor, request.kind, request.offset,
                        request.data, request.size);
}

PatchId OutOfCoreRuntime::installPatch(TensorId tensor, PatchKind kind,
                                       uint64_t offset,
                                       const void* data, size_t size) {
    std::lock_guard<std::mutex> lock(mutex_);

    PatchEntry entry;
    entry.id = nextPatchId_++;
    entry.tensor = tensor;
    entry.kind = kind;
    entry.offset = offset;
    if (data && size > 0) {
        entry.data.assign(static_cast<const uint8_t*>(data),
                          static_cast<const uint8_t*>(data) + size);
    }
    entry.enabled = true;
    patches_[entry.id] = std::move(entry);

    // Apply patch to tensor data if present
    auto tit = tensors_.find(tensor);
    if (tit != tensors_.end()) {
        auto& tdata = tit->second.data;
        if (offset + size > tdata.size()) {
            tdata.resize(offset + size);
        }
        if (data && size > 0) {
            std::memcpy(tdata.data() + offset, data, size);
        }
    }

    return entry.id;
}

bool OutOfCoreRuntime::removePatch(PatchId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return patches_.erase(id) > 0;
}

bool OutOfCoreRuntime::setPatchEnabled(PatchId id, bool enabled) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = patches_.find(id);
    if (it == patches_.end()) {
        return false;
    }
    it->second.enabled = enabled;
    return true;
}

bool OutOfCoreRuntime::reapplyPatches(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto tit = tensors_.find(id);
    if (tit == tensors_.end()) {
        return false;
    }
    auto& tdata = tit->second.data;
    std::fill(tdata.begin(), tdata.end(), uint8_t(0));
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
    ramUsed_ -= it->second.descriptor.size;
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
    ramUsed_ = 0;
    vramUsed_ = 0;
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
