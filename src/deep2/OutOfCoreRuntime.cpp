// ============================================================================
// OutOfCoreRuntime.cpp — Real implementation of OutOfCoreRuntime
// Replaces inline stub methods with working tensor/patch management.
// ============================================================================

#include "OutOfCoreRuntime.hpp"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>

namespace rawrxd {

FileStorage::FileStorage(const std::string& path) : path_(path) {
    // Only a regular file is a model storage source (canonical check).
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path_, ec) || ec) return;
    std::ifstream in(path_, std::ios::binary | std::ios::ate);
    if (!in) return;
    const auto end=in.tellg(); if(end<0) return; size_=static_cast<uint64_t>(end); valid_=true;
}
bool FileStorage::valid() const { return valid_; }
uint64_t FileStorage::size() const { return size_; }
bool FileStorage::read(uint64_t offset, void* destination, size_t bytes) {
    if(!valid_||(!destination&&bytes)||offset>size_||bytes>size_-offset) return false;
    if(!bytes) return true;
    std::ifstream in(path_,std::ios::binary); if(!in) return false;
    in.seekg(static_cast<std::streamoff>(offset)); in.read(static_cast<char*>(destination),static_cast<std::streamsize>(bytes)); return static_cast<size_t>(in.gcount())==bytes;
}
bool FileStorage::write(uint64_t offset,const void* source,size_t bytes){
    if(!valid_||(!source&&bytes)||offset>size_||bytes>size_-offset)return false;
    if(!bytes)return true;
    std::fstream io(path_,std::ios::binary|std::ios::in|std::ios::out);if(!io)return false;
    io.seekp(static_cast<std::streamoff>(offset));io.write(static_cast<const char*>(source),static_cast<std::streamsize>(bytes));io.flush();return io.good();
}
bool FileStorage::flush(){std::fstream io(path_,std::ios::binary|std::ios::in|std::ios::out);if(!io)return false;io.flush();return io.good();}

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
    if (!descriptor.size || descriptor.name.empty() || nextTensorId_ == 0) return;
    // cd01: honour an explicit descriptor id; otherwise allocate the next id.
    const TensorId id = descriptor.id ? descriptor.id : nextTensorId_;
    if (!id || tensors_.find(id) != tensors_.end()) return;
    if (!fitsRamLocked(descriptor.size)) return;
    TensorEntry entry;
    entry.descriptor = descriptor;
    entry.descriptor.id = id;
    entry.residency = Residency::RAM;
    entry.lastTouch = touchClock_++;
    // Bytes exist only when read from real storage; an unbacked tensor stays
    // empty until a full-extent patch initializes it (never zero-filled).
    if (descriptor.hasStorageBacking && storage_ && storage_->valid()) {
        try {
            entry.data.resize(descriptor.size);
            if (!storage_->read(descriptor.storageOffset, entry.data.data(), entry.data.size())) return;
        } catch (...) { return; }
    }
    try { if (!tensors_.emplace(id, std::move(entry)).second) return; } catch (...) { return; }
    if (id >= nextTensorId_) nextTensorId_ = id == (std::numeric_limits<TensorId>::max)() ? 0 : id + 1;
    ramUsed_ += descriptor.size;
}

bool OutOfCoreRuntime::hasTensor(TensorId id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return tensors_.find(id) != tensors_.end();
}

ResidencyLease OutOfCoreRuntime::acquire(TensorId id, Backend backend) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = tensors_.find(id);
    if (it == tensors_.end()) return ResidencyLease{};
    // Incomplete bytes are never handed to a consumer on any backend.
    if (it->second.data.empty() || it->second.data.size() != it->second.descriptor.size)
        return ResidencyLease{};
    it->second.lastTouch = touchClock_++;
    if (backend == Backend::GPU) {
        if (!backend_ || backend_->type() != Backend::GPU) return ResidencyLease{};
        if (it->second.deviceBuffer) {
            if (it->second.deviceBuffer->size() != it->second.descriptor.size) return ResidencyLease{};
            if (it->second.residency == Residency::RAM) ramUsed_ -= (std::min)(ramUsed_, it->second.descriptor.size);
            it->second.residency = Residency::VRAM;
            return ResidencyLease{id};
        }
        if (vramBudgetBytes_ && it->second.data.size() > vramBudgetBytes_ - (std::min)(vramUsed_, vramBudgetBytes_))
            return ResidencyLease{};
        std::shared_ptr<ExecutionBuffer> b;
        try { b = backend_->upload(it->second.data.data(), it->second.data.size()); } catch (...) { return ResidencyLease{}; }
        if (!b) return ResidencyLease{};
        if (b->size() != it->second.descriptor.size) {
            try { backend_->release(b); } catch (...) {}
            return ResidencyLease{};
        }
        if (it->second.residency == Residency::RAM) ramUsed_ -= (std::min)(ramUsed_, it->second.descriptor.size);
        it->second.deviceBuffer = b;
        vramUsed_ += it->second.descriptor.size;
        it->second.residency = Residency::VRAM;
    } else if (backend == Backend::CPU) {
        if (it->second.residency == Residency::VRAM && it->second.deviceBuffer) {
            if (!backend_) return ResidencyLease{};
            bool downloaded = false;
            try { downloaded = backend_->download(it->second.deviceBuffer, it->second.data.data(), it->second.data.size()); }
            catch (...) { downloaded = false; }
            if (!downloaded) return ResidencyLease{};
            try { backend_->release(it->second.deviceBuffer); } catch (...) { return ResidencyLease{}; }
            it->second.deviceBuffer.reset();
            vramUsed_ -= (std::min)(vramUsed_, it->second.descriptor.size);
            ramUsed_ += it->second.descriptor.size;
        }
        it->second.residency = Residency::RAM;
    } else {
        return ResidencyLease{};
    }
    return ResidencyLease{id};
}

bool OutOfCoreRuntime::execute(TensorId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = tensors_.find(id);
    if (it == tensors_.end()) {
        return false;
    }
    if (!backend_ || it->second.data.size() != it->second.descriptor.size || it->second.data.empty()) return false;
    // cd01: dispatch against the resident device buffer when one exists;
    // otherwise stage a temporary upload and always release it (canonical).
    if (it->second.deviceBuffer) {
        try { return backend_->execute(it->second.descriptor, it->second.deviceBuffer); }
        catch (...) { return false; }
    }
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

bool OutOfCoreRuntime::inspect(TensorId id,std::vector<uint8_t>& output) const { std::lock_guard<std::mutex> lock(mutex_); auto it=tensors_.find(id); if(it==tensors_.end()) return false; output=it->second.data; return true; }
bool OutOfCoreRuntime::inspectRange(TensorId id,uint64_t off,size_t n,std::vector<uint8_t>& output) const { std::lock_guard<std::mutex> lock(mutex_); auto it=tensors_.find(id); if(it==tensors_.end()||off>it->second.data.size()||n>it->second.data.size()-off) return false; output.assign(it->second.data.begin()+off,it->second.data.begin()+off+n); return true; }
bool OutOfCoreRuntime::overwrite(TensorId id,uint64_t off,const void* data,size_t n){ if(!data&&n) return false; std::lock_guard<std::mutex> lock(mutex_); auto it=tensors_.find(id); if(it==tensors_.end()||off>it->second.data.size()||n>it->second.data.size()-off) return false; if(n) std::memcpy(it->second.data.data()+off,data,n); it->second.dirty=true; it->second.lastTouch=touchClock_++; return true; }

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
    // Apply within the registered tensor extent. Only an empty tensor may be
    // initialized, and only by a full-extent patch (checked above).
    auto tit = target;
    {
        auto& tdata = tit->second.data;
        if (offset + size > tdata.size()) {
            try { tdata.resize(offset + size); } catch (...) { patches_.erase(id);return 0; }
        }
        if (data && size > 0) {
            // The caller's source can alias the tensor being resized above.
            // Copy from the stable patch-owned bytes, not from a dangling view.
            std::memcpy(tdata.data() + offset, insertedIt->second.data.data(), size);
        }
        tit->second.dirty = true;
        tit->second.lastTouch = touchClock_++;
    }

    ++nextPatchId_;
    return id;
}

bool OutOfCoreRuntime::removePatch(PatchId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it=patches_.find(id);if(it==patches_.end())return false;
    auto t=tensors_.find(it->second.tensor);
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
    // The legacy in-memory tensor has no immutable base snapshot.
    // Toggling a patch cannot truthfully restore those original bytes.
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
    if (tit->second.descriptor.hasStorageBacking && storage_ && storage_->valid()) {
        // cd01: the immutable base is re-read from storage before replay.
        if (tdata.size() != tit->second.descriptor.size) return false;
        bool readOk = false;
        try { readOk = storage_->read(tit->second.descriptor.storageOffset, tdata.data(), tdata.size()); }
        catch (...) { readOk = false; }
        if (!readOk) return false;
    } else {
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
    }
    for (const auto& [pid, pent] : patches_) {
        if (!pent.enabled || pent.tensor != id) continue;
        if (pent.offset > tdata.size() || pent.data.size() > tdata.size() - pent.offset) return false;
        std::memcpy(tdata.data() + pent.offset, pent.data.data(), pent.data.size());
    }
    tit->second.dirty = true;
    tit->second.lastTouch = touchClock_++;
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
    if (it == tensors_.end()) return false;
    const bool ramResident = it->second.residency == Residency::RAM;
    if (ramResident && it->second.descriptor.size > ramUsed_) return false;  // corrupt ledger: fail closed
    if (it->second.deviceBuffer) {
        if (!backend_) return false;  // cannot release device memory without its backend
        try { backend_->release(it->second.deviceBuffer); } catch (...) { return false; }
        it->second.deviceBuffer.reset();
        vramUsed_ -= (std::min)(vramUsed_, it->second.descriptor.size);
    }
    if (ramResident) ramUsed_ -= it->second.descriptor.size;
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
    // Residency byte counters are live accounting, not resettable telemetry.
    // Recompute them instead of corrupting admission-control state.
    std::lock_guard<std::mutex> lock(mutex_);
    // These are live allocation gauges, not cumulative statistics.
    // Preserve them while tensors remain registered (they also carry retained
    // patch charges, which a residency-only recount would drop).
}

size_t OutOfCoreRuntime::ramUsed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return ramUsed_;
}

size_t OutOfCoreRuntime::vramUsed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return vramUsed_;
}

size_t OutOfCoreRuntime::ramBudget() const { std::lock_guard<std::mutex> l(mutex_); return ramBudgetBytes_; }
size_t OutOfCoreRuntime::vramBudget() const { std::lock_guard<std::mutex> l(mutex_); return vramBudgetBytes_; }
size_t OutOfCoreRuntime::tensorSize(TensorId id) const { std::lock_guard<std::mutex> l(mutex_); auto i=tensors_.find(id); return i==tensors_.end()?0:i->second.descriptor.size; }
size_t OutOfCoreRuntime::residentBytes(Residency tier) const { std::lock_guard<std::mutex> l(mutex_); size_t n=0; for(const auto& kv:tensors_) if(kv.second.residency==tier){const auto z=kv.second.descriptor.size;if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;} return n; }
size_t OutOfCoreRuntime::patchCount() const { std::lock_guard<std::mutex> l(mutex_); return patches_.size(); }
bool OutOfCoreRuntime::canFitRAM(size_t b) const { std::lock_guard<std::mutex> l(mutex_); return !ramBudgetBytes_||b<=ramBudgetBytes_-std::min(ramUsed_,ramBudgetBytes_); }
bool OutOfCoreRuntime::canFitVRAM(size_t b) const { std::lock_guard<std::mutex> l(mutex_); return !vramBudgetBytes_||b<=vramBudgetBytes_-std::min(vramUsed_,vramBudgetBytes_); }
bool OutOfCoreRuntime::setRamBudget(size_t b){ std::lock_guard<std::mutex> l(mutex_); if(b&&b<ramUsed_)return false;ramBudgetBytes_=b;return true; }
bool OutOfCoreRuntime::setVramBudget(size_t b){ std::lock_guard<std::mutex> l(mutex_); if(b&&b<vramUsed_)return false;vramBudgetBytes_=b;return true; }
std::vector<TensorId> OutOfCoreRuntime::tensorIds() const { std::lock_guard<std::mutex> l(mutex_); std::vector<TensorId> v;v.reserve(tensors_.size());for(auto& kv:tensors_)v.push_back(kv.first);return v; }
std::vector<TensorId> OutOfCoreRuntime::residentTensorIds(Residency tier) const { std::lock_guard<std::mutex> l(mutex_);std::vector<TensorId>v;for(auto&kv:tensors_)if(kv.second.residency==tier)v.push_back(kv.first);return v; }
bool OutOfCoreRuntime::evictAll(){ std::lock_guard<std::mutex> l(mutex_);for(auto&kv:tensors_)if(kv.second.deviceBuffer&&backend_)backend_->release(kv.second.deviceBuffer);tensors_.clear();ramUsed_=vramUsed_=0;return true; }
bool OutOfCoreRuntime::evictResidency(Residency tier){ std::lock_guard<std::mutex> l(mutex_);for(auto i=tensors_.begin();i!=tensors_.end();){if(i->second.residency!=tier){++i;continue;}if(i->second.deviceBuffer&&backend_)backend_->release(i->second.deviceBuffer);if(tier==Residency::VRAM)vramUsed_-=std::min(vramUsed_,i->second.descriptor.size);else if(tier==Residency::RAM)ramUsed_-=std::min(ramUsed_,i->second.descriptor.size);i=tensors_.erase(i);}return true; }
bool OutOfCoreRuntime::hasBackend() const { std::lock_guard<std::mutex> l(mutex_);return backend_!=nullptr; }
Backend OutOfCoreRuntime::backendType() const { std::lock_guard<std::mutex> l(mutex_);return backend_?backend_->type():Backend::CPU; }

bool OutOfCoreRuntime::removeTensor(TensorId id){ std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end())return false;if(i->second.deviceBuffer&&backend_)backend_->release(i->second.deviceBuffer);ramUsed_-=std::min(ramUsed_,i->second.residency==Residency::RAM?i->second.descriptor.size:size_t(0));vramUsed_-=std::min(vramUsed_,i->second.residency==Residency::VRAM?i->second.descriptor.size:size_t(0));tensors_.erase(i);return true;}
bool OutOfCoreRuntime::clearPatches(){std::lock_guard<std::mutex>l(mutex_);patches_.clear();return true;}
bool OutOfCoreRuntime::patchExists(PatchId id)const{std::lock_guard<std::mutex>l(mutex_);return patches_.find(id)!=patches_.end();}
bool OutOfCoreRuntime::patchEnabled(PatchId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=patches_.find(id);return i!=patches_.end()&&i->second.enabled;}
size_t OutOfCoreRuntime::patchSize(PatchId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=patches_.find(id);return i==patches_.end()?0:i->second.data.size();}
TensorId OutOfCoreRuntime::patchTensor(PatchId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=patches_.find(id);return i==patches_.end()?0:i->second.tensor;}
size_t OutOfCoreRuntime::tensorCount()const{std::lock_guard<std::mutex>l(mutex_);return tensors_.size();}
bool OutOfCoreRuntime::empty()const{std::lock_guard<std::mutex>l(mutex_);return tensors_.empty();}
bool OutOfCoreRuntime::storageReady()const{std::lock_guard<std::mutex>l(mutex_);return storage_&&storage_->valid();}
uint64_t OutOfCoreRuntime::storageSize()const{std::lock_guard<std::mutex>l(mutex_);return storage_?storage_->size():0;}
bool OutOfCoreRuntime::loadFromStorage(TensorId id,uint64_t off){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end()||!storage_||!storage_->valid())return false;return storage_->read(off,i->second.data.data(),i->second.data.size());}
bool OutOfCoreRuntime::flushDevice(TensorId id){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end())return false;if(!i->second.deviceBuffer)return i->second.residency==Residency::RAM;if(!backend_||i->second.data.size()!=i->second.descriptor.size||!backend_->download(i->second.deviceBuffer,i->second.data.data(),i->second.data.size()))return false;backend_->release(i->second.deviceBuffer);i->second.deviceBuffer.reset();if(i->second.residency==Residency::VRAM)vramUsed_-=std::min(vramUsed_,i->second.descriptor.size);if(i->second.residency!=Residency::RAM)ramUsed_+=i->second.descriptor.size;i->second.residency=Residency::RAM;return true;}
bool OutOfCoreRuntime::promoteToGPU(TensorId id){return acquire(id,Backend::GPU).valid();}
bool OutOfCoreRuntime::demoteToRAM(TensorId id){return flushDevice(id);}
bool OutOfCoreRuntime::loadTensor(TensorId id){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end()||!i->second.descriptor.hasStorageBacking||!storage_||!storage_->valid())return false;return storage_->read(i->second.descriptor.storageOffset,i->second.data.data(),i->second.data.size());}
bool OutOfCoreRuntime::releaseDevice(TensorId id){return flushDevice(id);}
bool OutOfCoreRuntime::validateAccounting()const{std::lock_guard<std::mutex>l(mutex_);size_t r=0,v=0;for(auto&kv:tensors_){if(kv.second.residency==Residency::RAM)r+=kv.second.descriptor.size;if(kv.second.residency==Residency::VRAM)v+=kv.second.descriptor.size;}return r==ramUsed_&&v==vramUsed_;}

bool OutOfCoreRuntime::touch(TensorId id){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end())return false;i->second.lastTouch=touchClock_++;return true;}
uint64_t OutOfCoreRuntime::lastTouch(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);return i==tensors_.end()?0:i->second.lastTouch;}
bool OutOfCoreRuntime::isDirty(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);return i!=tensors_.end()&&i->second.dirty;}
bool OutOfCoreRuntime::markClean(TensorId id){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end())return false;i->second.dirty=false;return true;}
bool OutOfCoreRuntime::flushDirty(TensorId id){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end()||!i->second.dirty||!i->second.descriptor.hasStorageBacking||!storage_||!storage_->valid())return false;if(i->second.deviceBuffer&&backend_&&!backend_->download(i->second.deviceBuffer,i->second.data.data(),i->second.data.size()))return false;if(!storage_->write(i->second.descriptor.storageOffset,i->second.data.data(),i->second.data.size())||!storage_->flush())return false;i->second.dirty=false;return true;}
size_t OutOfCoreRuntime::flushAllDirty(){auto ids=dirtyTensorIds();size_t n=0;for(auto id:ids)n+=flushDirty(id)?1:0;return n;}
bool OutOfCoreRuntime::isStorageBacked(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);return i!=tensors_.end()&&i->second.descriptor.hasStorageBacking;}
uint64_t OutOfCoreRuntime::storageOffset(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);return i==tensors_.end()?0:i->second.descriptor.storageOffset;}
bool OutOfCoreRuntime::setStorageBacking(TensorId id,uint64_t off){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end()||!storage_||!storage_->valid()||off>storage_->size()||i->second.descriptor.size>storage_->size()-off)return false;i->second.descriptor.storageOffset=off;i->second.descriptor.hasStorageBacking=true;return true;}
TensorId OutOfCoreRuntime::leastRecentlyUsed(Residency tier)const{std::lock_guard<std::mutex>l(mutex_);TensorId id=0;uint64_t best=UINT64_MAX;for(auto&kv:tensors_)if(kv.second.residency==tier&&!kv.second.pinned&&kv.second.lastTouch<best){best=kv.second.lastTouch;id=kv.first;}return id;}
bool OutOfCoreRuntime::evictLeastRecentlyUsed(Residency tier){TensorId id=leastRecentlyUsed(tier);return id?evict(id):false;}
double OutOfCoreRuntime::ramPressure()const{std::lock_guard<std::mutex>l(mutex_);return ramBudgetBytes_?double(ramUsed_)/double(ramBudgetBytes_):0.0;}
double OutOfCoreRuntime::vramPressure()const{std::lock_guard<std::mutex>l(mutex_);return vramBudgetBytes_?double(vramUsed_)/double(vramBudgetBytes_):0.0;}
bool OutOfCoreRuntime::aboveRamPressure(double t)const{return ramPressure()>t;}
bool OutOfCoreRuntime::aboveVramPressure(double t)const{return vramPressure()>t;}
size_t OutOfCoreRuntime::evictUntilRamPressure(double t){size_t n=0;while(aboveRamPressure(t)){if(!evictLeastRecentlyUsed(Residency::RAM))break;++n;}return n;}
size_t OutOfCoreRuntime::evictUntilVramPressure(double t){size_t n=0;while(aboveVramPressure(t)){TensorId id=leastRecentlyUsed(Residency::VRAM);if(!id||!demoteToRAM(id))break;++n;}return n;}

bool OutOfCoreRuntime::prefetchCPU(TensorId id){return acquire(id,Backend::CPU).valid();}
bool OutOfCoreRuntime::prefetchGPU(TensorId id){return acquire(id,Backend::GPU).valid();}
size_t OutOfCoreRuntime::prefetchCPU(const std::vector<TensorId>& ids){size_t n=0;for(auto id:ids)n+=prefetchCPU(id)?1:0;return n;}
size_t OutOfCoreRuntime::prefetchGPU(const std::vector<TensorId>& ids){size_t n=0;for(auto id:ids)n+=prefetchGPU(id)?1:0;return n;}
bool OutOfCoreRuntime::executeCPU(TensorId id){if(!prefetchCPU(id))return false;return execute(id);}
bool OutOfCoreRuntime::executeGPU(TensorId id){if(!prefetchGPU(id))return false;return execute(id);}
bool OutOfCoreRuntime::hasDeviceBuffer(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);return i!=tensors_.end()&&bool(i->second.deviceBuffer);}
size_t OutOfCoreRuntime::deviceBufferSize(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);return i==tensors_.end()||!i->second.deviceBuffer?0:i->second.deviceBuffer->size();}
bool OutOfCoreRuntime::downloadDevice(TensorId id){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end()||!i->second.deviceBuffer||!backend_)return false;return backend_->download(i->second.deviceBuffer,i->second.data.data(),i->second.data.size());}
bool OutOfCoreRuntime::uploadDevice(TensorId id){return prefetchGPU(id);}
bool OutOfCoreRuntime::reloadStorageBacked(TensorId id){return loadTensor(id);}
size_t OutOfCoreRuntime::reloadStorageBacked(const std::vector<TensorId>& ids){size_t n=0;for(auto id:ids)n+=reloadStorageBacked(id)?1:0;return n;}
bool OutOfCoreRuntime::validateTensor(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);return i!=tensors_.end()&&i->second.data.size()==i->second.descriptor.size;}
bool OutOfCoreRuntime::validateStorageRange(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end()||!i->second.descriptor.hasStorageBacking||!storage_)return false;return i->second.descriptor.storageOffset<=storage_->size()&&i->second.descriptor.size<=storage_->size()-i->second.descriptor.storageOffset;}
bool OutOfCoreRuntime::validateBudgets()const{std::lock_guard<std::mutex>l(mutex_);return (!ramBudgetBytes_||ramUsed_<=ramBudgetBytes_)&&(!vramBudgetBytes_||vramUsed_<=vramBudgetBytes_);}

size_t OutOfCoreRuntime::storageBackedCount()const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(auto&kv:tensors_)n+=kv.second.descriptor.hasStorageBacking?1:0;return n;}
size_t OutOfCoreRuntime::dirtyCount()const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(auto&kv:tensors_)n+=kv.second.dirty?1:0;return n;}
size_t OutOfCoreRuntime::cpuResidentCount()const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(auto&kv:tensors_)n+=kv.second.residency==Residency::RAM;return n;}
size_t OutOfCoreRuntime::gpuResidentCount()const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(auto&kv:tensors_)n+=kv.second.residency==Residency::VRAM;return n;}
size_t OutOfCoreRuntime::nvmeResidentCount()const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(auto&kv:tensors_)n+=kv.second.residency==Residency::NVMe;return n;}
bool OutOfCoreRuntime::setResidency(TensorId id,Residency tier){if(tier==Residency::VRAM)return promoteToGPU(id);if(tier==Residency::RAM)return demoteToRAM(id);if(tier==Residency::NVMe)return markNVMe(id);return false;}
bool OutOfCoreRuntime::markNVMe(TensorId id){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end()||i->second.pinned||!i->second.descriptor.hasStorageBacking||i->second.dirty||!storage_||!storage_->valid()||i->second.descriptor.storageOffset>storage_->size()||i->second.descriptor.size>storage_->size()-i->second.descriptor.storageOffset)return false;if(static_cast<bool>(i->second.deviceBuffer)!=(i->second.residency==Residency::VRAM))return false;if(i->second.deviceBuffer){if(!backend_||i->second.deviceBuffer->size()!=i->second.descriptor.size)return false;const auto bytes=i->second.deviceBuffer->size();backend_->release(i->second.deviceBuffer);i->second.deviceBuffer.reset();vramUsed_-=std::min(vramUsed_,bytes);}if(i->second.residency==Residency::RAM)ramUsed_-=std::min(ramUsed_,i->second.descriptor.size);i->second.data.clear();i->second.data.shrink_to_fit();i->second.residency=Residency::NVMe;return true;}
bool OutOfCoreRuntime::restoreFromNVMe(TensorId id){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end()||i->second.residency!=Residency::NVMe||!storage_)return false;if(ramBudgetBytes_&&i->second.descriptor.size>ramBudgetBytes_-std::min(ramUsed_,ramBudgetBytes_))return false;i->second.data.resize(i->second.descriptor.size);if(!storage_->read(i->second.descriptor.storageOffset,i->second.data.data(),i->second.data.size())){i->second.data.clear();return false;}i->second.residency=Residency::RAM;ramUsed_+=i->second.descriptor.size;i->second.lastTouch=touchClock_++;return true;}
size_t OutOfCoreRuntime::restoreAllFromNVMe(){auto ids=residentTensorIds(Residency::NVMe);size_t n=0;for(auto id:ids)n+=restoreFromNVMe(id)?1:0;return n;}
size_t OutOfCoreRuntime::promoteManyToGPU(const std::vector<TensorId>&ids){size_t n=0;for(auto id:ids)n+=promoteToGPU(id)?1:0;return n;}
size_t OutOfCoreRuntime::demoteManyToRAM(const std::vector<TensorId>&ids){size_t n=0;for(auto id:ids)n+=demoteToRAM(id)?1:0;return n;}
size_t OutOfCoreRuntime::totalTensorBytes()const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(auto&kv:tensors_)n+=kv.second.descriptor.size;return n;}
size_t OutOfCoreRuntime::largestTensorBytes()const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(auto&kv:tensors_)n=std::max(n,kv.second.descriptor.size);return n;}
TensorId OutOfCoreRuntime::largestTensor()const{std::lock_guard<std::mutex>l(mutex_);TensorId id=0;size_t n=0;for(auto&kv:tensors_)if(kv.second.descriptor.size>n){n=kv.second.descriptor.size;id=kv.first;}return id;}
RuntimeStats OutOfCoreRuntime::recomputeStats()const{std::lock_guard<std::mutex>l(mutex_);RuntimeStats s{};s.tensorCount=tensors_.size();for(auto&kv:tensors_){if(kv.second.residency==Residency::RAM)s.ramUsed+=kv.second.descriptor.size;if(kv.second.residency==Residency::VRAM)s.vramUsed+=kv.second.descriptor.size;}return s;}

std::vector<TensorId> OutOfCoreRuntime::orderedTensorIds()const{return tensorIds();}
TensorId OutOfCoreRuntime::nextTensor(TensorId cur)const{auto v=orderedTensorIds();auto i=std::find(v.begin(),v.end(),cur);return i!=v.end()&&++i!=v.end()?*i:0;}
TensorId OutOfCoreRuntime::previousTensor(TensorId cur)const{auto v=orderedTensorIds();auto i=std::find(v.begin(),v.end(),cur);return i!=v.end()&&i!=v.begin()?*--i:0;}
Residency OutOfCoreRuntime::preferredResidency(Backend b)const{return b==Backend::GPU?Residency::VRAM:Residency::RAM;}
bool OutOfCoreRuntime::ensureRAM(TensorId id){Residency r=residency(id);if(r==Residency::RAM)return true;if(r==Residency::NVMe)return restoreFromNVMe(id);return demoteToRAM(id);}
bool OutOfCoreRuntime::ensureVRAM(TensorId id){if(residency(id)==Residency::NVMe&&!restoreFromNVMe(id))return false;return promoteToGPU(id);}
bool OutOfCoreRuntime::ensureNVMe(TensorId id){return residency(id)==Residency::NVMe||markNVMe(id);}
bool OutOfCoreRuntime::prepareForExecution(TensorId id,Backend b){return b==Backend::GPU?ensureVRAM(id):ensureRAM(id);}
bool OutOfCoreRuntime::executePrepared(TensorId id){return execute(id);}
bool OutOfCoreRuntime::retireAfterExecution(TensorId id,Residency target){if(target==Residency::NVMe&&isDirty(id)&&!flushDirty(id))return false;return setResidency(id,target);}
size_t OutOfCoreRuntime::retireBefore(TensorId id,Residency target){auto v=orderedTensorIds();size_t n=0;for(auto x:v){if(x==id)break;n+=setResidency(x,target)?1:0;}return n;}
bool OutOfCoreRuntime::prefetchNext(TensorId cur,Backend b){TensorId n=nextTensor(cur);return n&&prepareForExecution(n,b);}
size_t OutOfCoreRuntime::prefetchWindow(TensorId first,size_t count,Backend b){auto v=orderedTensorIds();auto i=std::find(v.begin(),v.end(),first);size_t n=0;for(;i!=v.end()&&count--;++i)n+=prepareForExecution(*i,b)?1:0;return n;}
size_t OutOfCoreRuntime::prefetchAfter(TensorId id,size_t count,Backend b){TensorId n=nextTensor(id);return n?prefetchWindow(n,count,b):0;}
bool OutOfCoreRuntime::canExecute(TensorId id,Backend b)const{std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end()||!backend_)return false;if(b==Backend::GPU)return backend_->type()==Backend::GPU&&(i->second.residency==Residency::VRAM||(!vramBudgetBytes_||i->second.descriptor.size<=vramBudgetBytes_-std::min(vramUsed_,vramBudgetBytes_)));return i->second.residency!=Residency::NVMe||(!ramBudgetBytes_||i->second.descriptor.size<=ramBudgetBytes_-std::min(ramUsed_,ramBudgetBytes_));}

size_t OutOfCoreRuntime::freeRAMBytes()const{std::lock_guard<std::mutex>l(mutex_);return ramBudgetBytes_?ramBudgetBytes_-std::min(ramUsed_,ramBudgetBytes_):SIZE_MAX;}
size_t OutOfCoreRuntime::freeVRAMBytes()const{std::lock_guard<std::mutex>l(mutex_);return vramBudgetBytes_?vramBudgetBytes_-std::min(vramUsed_,vramBudgetBytes_):SIZE_MAX;}
bool OutOfCoreRuntime::reserveRAM(size_t b)const{return freeRAMBytes()>=b;}
bool OutOfCoreRuntime::reserveVRAM(size_t b)const{return freeVRAMBytes()>=b;}
bool OutOfCoreRuntime::admit(TensorId id,Backend b)const{size_t n=additionalBytes(id,b);return hasTensor(id)&&(b==Backend::GPU?reserveVRAM(n):reserveRAM(n));}
size_t OutOfCoreRuntime::windowBytes(const std::vector<TensorId>&ids)const{size_t n=0;for(auto id:ids){const size_t bytes=tensorSize(id);if(bytes>std::numeric_limits<size_t>::max()-n)return std::numeric_limits<size_t>::max();n+=bytes;}return n;}
size_t OutOfCoreRuntime::additionalBytes(TensorId id,Backend b)const{if(!hasTensor(id))return std::numeric_limits<size_t>::max();const auto r=residency(id);if((b==Backend::GPU&&r==Residency::VRAM)||(b==Backend::CPU&&r==Residency::RAM))return 0;return tensorSize(id);}
size_t OutOfCoreRuntime::windowAdditionalBytes(const std::vector<TensorId>&ids,Backend b)const{size_t n=0;for(auto id:ids){const auto z=additionalBytes(id,b);if(z==std::numeric_limits<size_t>::max()||z>std::numeric_limits<size_t>::max()-n)return std::numeric_limits<size_t>::max();n+=z;}return n;}
bool OutOfCoreRuntime::admitWindow(const std::vector<TensorId>&ids,Backend b)const{size_t n=windowAdditionalBytes(ids,b);return n!=std::numeric_limits<size_t>::max()&&(b==Backend::GPU?reserveVRAM(n):reserveRAM(n));}
std::vector<TensorId> OutOfCoreRuntime::lruOrder(Residency tier)const{std::lock_guard<std::mutex>l(mutex_);std::vector<std::pair<uint64_t,TensorId>>p;for(auto&kv:tensors_)if(kv.second.residency==tier)p.push_back({kv.second.lastTouch,kv.first});std::sort(p.begin(),p.end());std::vector<TensorId>v;for(auto&x:p)v.push_back(x.second);return v;}
std::vector<TensorId> OutOfCoreRuntime::dirtyTensorIds()const{std::lock_guard<std::mutex>l(mutex_);std::vector<TensorId>v;for(auto&kv:tensors_)if(kv.second.dirty)v.push_back(kv.first);return v;}
std::vector<TensorId> OutOfCoreRuntime::cleanTensorIds()const{std::lock_guard<std::mutex>l(mutex_);std::vector<TensorId>v;for(auto&kv:tensors_)if(!kv.second.dirty)v.push_back(kv.first);return v;}
size_t OutOfCoreRuntime::cleanResidentBytes(Residency tier)const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(const auto&kv:tensors_)if(kv.second.residency==tier&&!kv.second.dirty){const auto z=kv.second.descriptor.size;if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::dirtyResidentBytes(Residency tier)const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(const auto&kv:tensors_)if(kv.second.residency==tier&&kv.second.dirty){const auto z=kv.second.descriptor.size;if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::spillCleanToNVMe(size_t target){size_t n=0;for(auto id:lruOrder(Residency::RAM)){if(n>=target)break;size_t b=tensorSize(id);if(!isDirty(id)&&markNVMe(id))n+=b;}return n;}
size_t OutOfCoreRuntime::demoteGPUToRAM(size_t target){size_t n=0;for(auto id:lruOrder(Residency::VRAM)){if(n>=target)break;if(isPinned(id))continue;size_t b=tensorSize(id);if(demoteToRAM(id))n+=b;}return n;}
bool OutOfCoreRuntime::applyPressurePolicy(double rh,double vh){if(vramBudgetBytes_&&vramPressure()>vh)demoteGPUToRAM(vramUsed_-size_t(vramBudgetBytes_*vh));if(ramBudgetBytes_&&ramPressure()>rh)spillCleanToNVMe(ramUsed_-size_t(ramBudgetBytes_*rh));return ramPressure()<=rh&&vramPressure()<=vh;}

bool OutOfCoreRuntime::pin(TensorId id){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end())return false;i->second.pinned=true;return true;}
bool OutOfCoreRuntime::unpin(TensorId id){std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end())return false;i->second.pinned=false;return true;}
bool OutOfCoreRuntime::isPinned(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);return i!=tensors_.end()&&i->second.pinned;}
size_t OutOfCoreRuntime::pinnedCount()const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(auto&kv:tensors_)n+=kv.second.pinned?1:0;return n;}
size_t OutOfCoreRuntime::pinnedBytes()const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(const auto&kv:tensors_)if(kv.second.pinned){const auto z=kv.second.descriptor.size;if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
bool OutOfCoreRuntime::setPressureTargets(double r,double v){if(r<=0||r>1||v<=0||v>1)return false;std::lock_guard<std::mutex>l(mutex_);ramPressureTarget_=r;vramPressureTarget_=v;return true;}
double OutOfCoreRuntime::ramPressureTarget()const{std::lock_guard<std::mutex>l(mutex_);return ramPressureTarget_;}
double OutOfCoreRuntime::vramPressureTarget()const{std::lock_guard<std::mutex>l(mutex_);return vramPressureTarget_;}
size_t OutOfCoreRuntime::enforcePressureTargets(){const size_t beforeRAM=ramUsed(),beforeVRAM=vramUsed();applyPressurePolicy(ramPressureTarget(),vramPressureTarget());const size_t afterRAM=ramUsed(),afterVRAM=vramUsed();return (beforeRAM>afterRAM?beforeRAM-afterRAM:0)+(beforeVRAM>afterVRAM?beforeVRAM-afterVRAM:0);}
bool OutOfCoreRuntime::automaticEviction()const{std::lock_guard<std::mutex>l(mutex_);return automaticEviction_;}
void OutOfCoreRuntime::setAutomaticEviction(bool e){std::lock_guard<std::mutex>l(mutex_);automaticEviction_=e;}
uint64_t OutOfCoreRuntime::touchClock()const{std::lock_guard<std::mutex>l(mutex_);return touchClock_;}
bool OutOfCoreRuntime::beginStep(TensorId id,Backend b,size_t lookahead){if(automaticEviction())enforcePressureTargets();if(!prepareForExecution(id,b))return false;prefetchAfter(id,lookahead,b);return true;}
bool OutOfCoreRuntime::endStep(TensorId id,Residency target){touch(id);return retireAfterExecution(id,target);}
size_t OutOfCoreRuntime::runSequential(const std::vector<TensorId>&ids,Backend b,size_t lookahead,Residency target){size_t n=0;for(auto id:ids){if(!beginStep(id,b,lookahead)||!executePrepared(id))break;++n;if(isPinned(id))touch(id);else if(!endStep(id,target))break;}return n;}

bool OutOfCoreRuntime::syncDeviceToRAM(TensorId id){return downloadDevice(id);}
bool OutOfCoreRuntime::syncRAMToDevice(TensorId id){return uploadDevice(id);}
bool OutOfCoreRuntime::syncDeviceToStorage(TensorId id){if(hasDeviceBuffer(id)&&!syncDeviceToRAM(id))return false;return flushDirty(id);}
bool OutOfCoreRuntime::syncStorageToDevice(TensorId id){if(!loadTensor(id))return false;return syncRAMToDevice(id);}
bool OutOfCoreRuntime::persistBeforeEvict(TensorId id){return !isDirty(id)||flushDirty(id);}
bool OutOfCoreRuntime::safeEvict(TensorId id){if(isPinned(id)||!persistBeforeEvict(id))return false;return evict(id);}
size_t OutOfCoreRuntime::safeEvictResidency(Residency r){auto ids=residentTensorIds(r);size_t n=0;for(auto id:ids)n+=safeEvict(id)?1:0;return n;}
size_t OutOfCoreRuntime::safeEvictAll(){auto ids=tensorIds();size_t n=0;for(auto id:ids)n+=safeEvict(id)?1:0;return n;}
bool OutOfCoreRuntime::invalidateDevice(TensorId id){return releaseDevice(id);}
bool OutOfCoreRuntime::patchAndSync(TensorId id){if(!reapplyPatches(id))return false;if(hasDeviceBuffer(id)){invalidateDevice(id);return uploadDevice(id);}return true;}
size_t OutOfCoreRuntime::patchAndSyncAll(){auto ids=tensorIds();size_t n=0;for(auto id:ids)n+=patchAndSync(id)?1:0;return n;}
bool OutOfCoreRuntime::reloadAndPatch(TensorId id){if(!loadTensor(id))return false;return reapplyPatches(id);}
size_t OutOfCoreRuntime::reloadAndPatchAll(){auto ids=tensorIds();size_t n=0;for(auto id:ids)n+=reloadAndPatch(id)?1:0;return n;}
bool OutOfCoreRuntime::coherent(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);auto i=tensors_.find(id);if(i==tensors_.end())return false;if(i->second.residency==Residency::VRAM)return bool(i->second.deviceBuffer);if(i->second.residency==Residency::NVMe)return i->second.descriptor.hasStorageBacking&&!i->second.dirty;return i->second.data.size()==i->second.descriptor.size;}
size_t OutOfCoreRuntime::coherentCount()const{auto ids=tensorIds();size_t n=0;for(auto id:ids)n+=coherent(id)?1:0;return n;}

bool OutOfCoreRuntime::flushDirtyWindow(const std::vector<TensorId>& ids){for(auto id:ids)if(isDirty(id)&&!flushDirty(id))return false;return true;}
size_t OutOfCoreRuntime::flushDirtyResidency(Residency r){auto ids=residentTensorIds(r);size_t n=0;for(auto id:ids)if(isDirty(id)&&flushDirty(id))++n;return n;}
bool OutOfCoreRuntime::persistAndDemote(TensorId id,Residency target){if(isDirty(id)&&!flushDirty(id))return false;if(target==Residency::RAM)return demoteToRAM(id);if(target==Residency::NVMe){if(!isStorageBacked(id))return false;if(hasDeviceBuffer(id)&&!releaseDevice(id))return false;return markNVMe(id);}return target==Residency::VRAM?promoteToGPU(id):false;}

bool OutOfCoreRuntime::patchReplace(PatchId id,const void*d,size_t n){if(!d&&n)return false;std::lock_guard<std::mutex>l(mutex_);auto p=patches_.find(id);if(p==patches_.end())return false;auto t=tensors_.find(p->second.tensor);if(t==tensors_.end()||p->second.offset>t->second.data.size()||n>t->second.data.size()-p->second.offset)return false;p->second.data.assign((const uint8_t*)d,(const uint8_t*)d+n);return true;}
bool OutOfCoreRuntime::patchResize(PatchId id,size_t n,uint8_t fill){std::lock_guard<std::mutex>l(mutex_);auto p=patches_.find(id);if(p==patches_.end())return false;auto t=tensors_.find(p->second.tensor);if(t==tensors_.end()||p->second.offset>t->second.data.size()||n>t->second.data.size()-p->second.offset)return false;p->second.data.resize(n,fill);return true;}
bool OutOfCoreRuntime::patchMove(PatchId id,uint64_t off){std::lock_guard<std::mutex>l(mutex_);auto p=patches_.find(id);if(p==patches_.end())return false;auto t=tensors_.find(p->second.tensor);if(t==tensors_.end()||off>t->second.data.size()||p->second.data.size()>t->second.data.size()-off)return false;p->second.offset=off;return true;}
bool OutOfCoreRuntime::patchRetarget(PatchId id,TensorId tid){std::lock_guard<std::mutex>l(mutex_);auto p=patches_.find(id);auto t=tensors_.find(tid);if(p==patches_.end()||t==tensors_.end()||p->second.offset>t->second.data.size()||p->second.data.size()>t->second.data.size()-p->second.offset)return false;p->second.tensor=tid;return true;}
bool OutOfCoreRuntime::patchSetKind(PatchId id,PatchKind k){std::lock_guard<std::mutex>l(mutex_);auto p=patches_.find(id);if(p==patches_.end())return false;p->second.kind=k;return true;}
PatchKind OutOfCoreRuntime::patchKind(PatchId id)const{std::lock_guard<std::mutex>l(mutex_);auto p=patches_.find(id);return p==patches_.end()?PatchKind::Replace:p->second.kind;}
uint64_t OutOfCoreRuntime::patchOffset(PatchId id)const{std::lock_guard<std::mutex>l(mutex_);auto p=patches_.find(id);return p==patches_.end()?0:p->second.offset;}
std::vector<PatchId> OutOfCoreRuntime::patchIds()const{std::lock_guard<std::mutex>l(mutex_);std::vector<PatchId>v;for(auto&x:patches_)v.push_back(x.first);return v;}
std::vector<PatchId> OutOfCoreRuntime::tensorPatchIds(TensorId id)const{std::lock_guard<std::mutex>l(mutex_);std::vector<PatchId>v;for(auto&x:patches_)if(x.second.tensor==id)v.push_back(x.first);return v;}
size_t OutOfCoreRuntime::enabledPatchCount()const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(auto&x:patches_)n+=x.second.enabled;return n;}
size_t OutOfCoreRuntime::disabledPatchCount()const{return patchCount()-enabledPatchCount();}
size_t OutOfCoreRuntime::tensorPatchCount(TensorId id)const{return tensorPatchIds(id).size();}
bool OutOfCoreRuntime::enableTensorPatches(TensorId id){auto v=tensorPatchIds(id);for(auto p:v)if(!setPatchEnabled(p,true))return false;return true;}
bool OutOfCoreRuntime::disableTensorPatches(TensorId id){auto v=tensorPatchIds(id);for(auto p:v)if(!setPatchEnabled(p,false))return false;return true;}
bool OutOfCoreRuntime::removeTensorPatches(TensorId id){auto v=tensorPatchIds(id);for(auto p:v)if(!removePatch(p))return false;return true;}

bool OutOfCoreRuntime::flushAndEvict(TensorId id){return persistBeforeEvict(id)&&safeEvict(id);}
size_t OutOfCoreRuntime::flushAndEvictMany(const std::vector<TensorId>&ids){size_t n=0;for(auto id:ids)n+=flushAndEvict(id)?1:0;return n;}
size_t OutOfCoreRuntime::flushAndEvictCleanFirst(size_t target){size_t freed=0;auto ids=lruOrder(Residency::RAM);for(auto id:ids){if(freed>=target)break;if(isPinned(id))continue;auto n=tensorSize(id);if(!isDirty(id)&&safeEvict(id))freed+=n;}if(freed<target)for(auto id:ids){if(freed>=target)break;if(!hasTensor(id)||isPinned(id)||!isDirty(id))continue;auto n=tensorSize(id);if(flushAndEvict(id))freed+=n;}return freed;}
size_t OutOfCoreRuntime::reclaimRAM(size_t target){return reclaimRAMPlan(target,true);}
size_t OutOfCoreRuntime::reclaimVRAM(size_t target){size_t freed=0;for(auto id:reclaimCandidates(Residency::VRAM,true)){if(freed>=target)break;const auto n=tensorSize(id);const bool ok=n<=freeRAMBytes()?demoteToRAM(id):persistAndDemote(id,Residency::NVMe);if(ok){if(n>SIZE_MAX-freed)return SIZE_MAX;freed+=n;}}return freed;}
bool OutOfCoreRuntime::ensureBudgetFor(TensorId id,Backend b){auto n=tensorSize(id);if(!n)return false;if(b==Backend::CPU){if(canFitRAM(n))return true;reclaimRAM(n>freeRAMBytes()?n-freeRAMBytes():0);return canFitRAM(n);}if(canFitVRAM(n))return true;reclaimVRAM(n>freeVRAMBytes()?n-freeVRAMBytes():0);return canFitVRAM(n);}
bool OutOfCoreRuntime::ensureWindowBudget(const std::vector<TensorId>&ids,Backend b){auto n=windowAdditionalBytes(ids,b);if(n==std::numeric_limits<size_t>::max())return false;if(b==Backend::CPU){if(reserveRAM(n))return true;reclaimRAM(n>freeRAMBytes()?n-freeRAMBytes():0);return reserveRAM(n);}if(reserveVRAM(n))return true;reclaimVRAM(n>freeVRAMBytes()?n-freeVRAMBytes():0);return reserveVRAM(n);}
size_t OutOfCoreRuntime::reclaimForRAM(size_t n){return reclaimRAM(n);}
size_t OutOfCoreRuntime::reclaimForVRAM(size_t n){return reclaimVRAM(n);}
bool OutOfCoreRuntime::canPersist(TensorId id)const{return hasTensor(id)&&isStorageBacked(id)&&storageReady()&&validateStorageRange(id);}
bool OutOfCoreRuntime::canEvictSafely(TensorId id)const{return hasTensor(id)&&!isPinned(id)&&(!isDirty(id)||canPersist(id));}
size_t OutOfCoreRuntime::evictableBytes(Residency r)const{size_t n=0;for(auto id:residentTensorIds(r))if(canEvictSafely(id))n+=tensorSize(id);return n;}
size_t OutOfCoreRuntime::dirtyEvictableBytes(Residency r)const{size_t n=0;for(auto id:residentTensorIds(r))if(isDirty(id)&&canEvictSafely(id))n+=tensorSize(id);return n;}
size_t OutOfCoreRuntime::cleanEvictableBytes(Residency r)const{size_t n=0;for(auto id:residentTensorIds(r))if(!isDirty(id)&&canEvictSafely(id))n+=tensorSize(id);return n;}
bool OutOfCoreRuntime::quiesce(){const auto before=dirtyCount();const auto flushed=flushAllDirty();return flushed==before&&dirtyCount()==0&&validateAccounting()&&validateBudgets();}

bool OutOfCoreRuntime::pinWindow(const std::vector<TensorId>&ids){std::vector<TensorId>done;for(auto id:ids){if(!pin(id)){for(auto x:done)unpin(x);return false;}done.push_back(id);}return true;}
bool OutOfCoreRuntime::unpinWindow(const std::vector<TensorId>&ids){bool ok=true;for(auto id:ids)ok=unpin(id)&&ok;return ok;}
bool OutOfCoreRuntime::prepareWindow(const std::vector<TensorId>&ids,Backend b){if(!ensureWindowBudget(ids,b))return false;if(!pinWindow(ids))return false;for(auto id:ids)if(!prepareForExecution(id,b)){unpinWindow(ids);return false;}return true;}

size_t OutOfCoreRuntime::ramTargetBytes()const{return static_cast<size_t>(static_cast<double>(ramBudget())*ramPressureTarget());}
size_t OutOfCoreRuntime::vramTargetBytes()const{return static_cast<size_t>(static_cast<double>(vramBudget())*vramPressureTarget());}
size_t OutOfCoreRuntime::ramOverTargetBytes()const{const auto used=ramUsed(),target=ramTargetBytes();return used>target?used-target:0;}
size_t OutOfCoreRuntime::vramOverTargetBytes()const{const auto used=vramUsed(),target=vramTargetBytes();return used>target?used-target:0;}
bool OutOfCoreRuntime::pressureTargetsSatisfied()const{return ramOverTargetBytes()==0&&vramOverTargetBytes()==0;}
size_t OutOfCoreRuntime::pinnedResidentBytes(Residency r)const{size_t n=0;for(auto id:residentTensorIds(r))if(isPinned(id)){const auto b=tensorSize(id);if(b>std::numeric_limits<size_t>::max()-n)return std::numeric_limits<size_t>::max();n+=b;}return n;}
size_t OutOfCoreRuntime::unpinnedResidentBytes(Residency r)const{const auto all=residentBytes(r),pin=pinnedResidentBytes(r);return all>=pin?all-pin:0;}
size_t OutOfCoreRuntime::totalDirtyBytes()const{size_t n=0;for(auto id:dirtyTensorIds()){const auto b=tensorSize(id);if(b>std::numeric_limits<size_t>::max()-n)return std::numeric_limits<size_t>::max();n+=b;}return n;}
size_t OutOfCoreRuntime::totalCleanBytes()const{size_t n=0;for(auto id:cleanTensorIds()){const auto b=tensorSize(id);if(b>std::numeric_limits<size_t>::max()-n)return std::numeric_limits<size_t>::max();n+=b;}return n;}
size_t OutOfCoreRuntime::storageBackedBytes()const{size_t n=0;for(auto id:tensorIds())if(isStorageBacked(id)){const auto b=tensorSize(id);if(b>SIZE_MAX-n)return SIZE_MAX;n+=b;}return n;}
size_t OutOfCoreRuntime::coherentBytes()const{size_t n=0;for(auto id:tensorIds())if(coherent(id)){const auto b=tensorSize(id);if(b>std::numeric_limits<size_t>::max()-n)return std::numeric_limits<size_t>::max();n+=b;}return n;}
size_t OutOfCoreRuntime::incoherentCount()const{const auto all=tensorCount(),good=coherentCount();return all>=good?all-good:0;}
size_t OutOfCoreRuntime::executableCount(Backend b)const{size_t n=0;for(auto id:tensorIds())n+=canExecute(id,b)?1:0;return n;}
size_t OutOfCoreRuntime::admittedCount(Backend b)const{size_t n=0;for(auto id:tensorIds())n+=admit(id,b)?1:0;return n;}
bool OutOfCoreRuntime::validateAllTensors()const{for(auto id:tensorIds())if(!validateTensor(id)||!validateStorageRange(id))return false;return validateAccounting()&&validateBudgets();}

bool OutOfCoreRuntime::retireWindow(const std::vector<TensorId>&v,Residency r){if(v.empty()||windowHasDuplicates(v)||!windowAllPresent(v))return false;if(r==Residency::NVMe){if(!canRetireWindow(v,r)||!persistWindowForRetirement(v,r))return false;if(!unpinWindow(v))return false;for(auto id:v)if(!markNVMe(id)){for(auto x:v)if(hasTensor(x))pin(x);return false;}return true;}bool ok=true;for(auto id:v)if(!retireAfterExecution(id,r))ok=false;const bool unpinned=unpinWindow(v);return ok&&unpinned;}
bool OutOfCoreRuntime::executeWindow(const std::vector<TensorId>&v,Backend b,Residency r){if(!prepareWindow(v,b))return false;for(auto id:v)if(!executePrepared(id)){unpinWindow(v);return false;}return retireWindow(v,r);}
bool OutOfCoreRuntime::touchWindow(const std::vector<TensorId>&v){for(auto id:v)if(!touch(id))return false;return true;}
bool OutOfCoreRuntime::validateWindow(const std::vector<TensorId>&v)const{for(auto id:v)if(!validateTensor(id))return false;return true;}
bool OutOfCoreRuntime::windowCoherent(const std::vector<TensorId>&v)const{for(auto id:v)if(!coherent(id))return false;return true;}
size_t OutOfCoreRuntime::windowResidentBytes(const std::vector<TensorId>&v,Residency r)const{size_t n=0;for(auto id:v)if(residency(id)==r){const auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::windowDirtyBytes(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(isDirty(id)){const auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::windowPinnedBytes(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(isPinned(id)){const auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
bool OutOfCoreRuntime::flushWindow(const std::vector<TensorId>&v){return flushDirtyWindow(v);}
bool OutOfCoreRuntime::patchWindow(const std::vector<TensorId>&v){for(auto id:v)if(!patchAndSync(id))return false;return true;}
bool OutOfCoreRuntime::reloadWindow(const std::vector<TensorId>&v){for(auto id:v)if(!reloadAndPatch(id))return false;return true;}
bool OutOfCoreRuntime::ensureWindowRAM(const std::vector<TensorId>&v){for(auto id:v)if(!ensureRAM(id))return false;return true;}
bool OutOfCoreRuntime::ensureWindowVRAM(const std::vector<TensorId>&v){for(auto id:v)if(!ensureVRAM(id))return false;return true;}
bool OutOfCoreRuntime::ensureWindowNVMe(const std::vector<TensorId>&v){for(auto id:v)if(!ensureNVMe(id))return false;return true;}

std::vector<TensorId> OutOfCoreRuntime::fitWindow(const std::vector<TensorId>&v,Backend b)const{std::vector<TensorId>o;size_t cap=maxWindowBytes(b),n=0;for(auto id:v){auto z=additionalBytes(id,b);if(z==std::numeric_limits<size_t>::max()||z>cap-n)break;o.push_back(id);n+=z;}return o;}
size_t OutOfCoreRuntime::fitWindowCount(const std::vector<TensorId>&v,Backend b)const{return fitWindow(v,b).size();}
size_t OutOfCoreRuntime::maxWindowBytes(Backend b)const{return b==Backend::CPU?freeRAMBytes():freeVRAMBytes();}
bool OutOfCoreRuntime::windowFits(const std::vector<TensorId>&v,Backend b)const{return windowBytes(v)<=maxWindowBytes(b);}
std::vector<TensorId> OutOfCoreRuntime::splitWindow(const std::vector<TensorId>&v,Backend b)const{return fitWindow(v,b);}
std::vector<TensorId> OutOfCoreRuntime::overflowWindow(const std::vector<TensorId>&v,Backend b)const{auto n=fitWindowCount(v,b);return std::vector<TensorId>(v.begin()+n,v.end());}
size_t OutOfCoreRuntime::overflowWindowBytes(const std::vector<TensorId>&v,Backend b)const{return windowBytes(overflowWindow(v,b));}
bool OutOfCoreRuntime::admitAndPrepareWindow(const std::vector<TensorId>&v,Backend b){return ensureWindowBudget(v,b)&&prepareWindow(v,b);}
bool OutOfCoreRuntime::executeFittedWindow(const std::vector<TensorId>&v,Backend b,Residency r){auto f=fitWindow(v,b);return !f.empty()&&executeWindow(f,b,r);}
size_t OutOfCoreRuntime::executeWindowBatches(const std::vector<TensorId>&v,Backend b,Residency r){size_t n=0,pos=0;while(pos<v.size()){std::vector<TensorId>tail(v.begin()+pos,v.end());auto f=fitWindow(tail,b);if(f.empty()||!executeWindow(f,b,r))break;pos+=f.size();++n;}return n;}
bool OutOfCoreRuntime::prefetchFittedWindow(const std::vector<TensorId>&v,Backend b){auto f=fitWindow(v,b);return f.empty()?false:(b==Backend::CPU?prefetchCPU(f)==f.size():prefetchGPU(f)==f.size());}
size_t OutOfCoreRuntime::fittedWindowBytes(const std::vector<TensorId>&v,Backend b)const{return windowBytes(fitWindow(v,b));}
double OutOfCoreRuntime::fittedWindowRatio(const std::vector<TensorId>&v,Backend b)const{auto total=windowBytes(v);return total?double(fittedWindowBytes(v,b))/double(total):1.0;}
bool OutOfCoreRuntime::hasWindowCapacity(Backend b)const{return maxWindowBytes(b)>0;}
size_t OutOfCoreRuntime::availableWindowBytes(Backend b)const{return maxWindowBytes(b);}

size_t OutOfCoreRuntime::pinMany(const std::vector<TensorId>&v){size_t n=0;for(auto id:v)n+=pin(id)?1:0;return n;}
size_t OutOfCoreRuntime::unpinMany(const std::vector<TensorId>&v){size_t n=0;for(auto id:v)n+=unpin(id)?1:0;return n;}
size_t OutOfCoreRuntime::touchMany(const std::vector<TensorId>&v){size_t n=0;for(auto id:v)n+=touch(id)?1:0;return n;}
size_t OutOfCoreRuntime::ensureRAMMany(const std::vector<TensorId>&v){size_t n=0;for(auto id:v)n+=ensureRAM(id)?1:0;return n;}
size_t OutOfCoreRuntime::ensureVRAMMany(const std::vector<TensorId>&v){size_t n=0;for(auto id:v)n+=ensureVRAM(id)?1:0;return n;}
size_t OutOfCoreRuntime::ensureNVMeMany(const std::vector<TensorId>&v){size_t n=0;for(auto id:v)n+=ensureNVMe(id)?1:0;return n;}
size_t OutOfCoreRuntime::persistMany(const std::vector<TensorId>&v){size_t n=0;for(auto id:v)n+=persistBeforeEvict(id)?1:0;return n;}
size_t OutOfCoreRuntime::safeEvictMany(const std::vector<TensorId>&v){size_t n=0;for(auto id:v)n+=safeEvict(id)?1:0;return n;}
size_t OutOfCoreRuntime::coherentMany(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)n+=coherent(id)?1:0;return n;}
size_t OutOfCoreRuntime::validateMany(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)n+=(validateTensor(id)&&validateStorageRange(id))?1:0;return n;}
size_t OutOfCoreRuntime::patchAndSyncMany(const std::vector<TensorId>&v){size_t n=0;for(auto id:v)n+=patchAndSync(id)?1:0;return n;}
size_t OutOfCoreRuntime::reloadAndPatchMany(const std::vector<TensorId>&v){size_t n=0;for(auto id:v)n+=reloadAndPatch(id)?1:0;return n;}
size_t OutOfCoreRuntime::prepareMany(const std::vector<TensorId>&v,Backend b){size_t n=0;for(auto id:v)n+=prepareForExecution(id,b)?1:0;return n;}
size_t OutOfCoreRuntime::executePreparedMany(const std::vector<TensorId>&v){size_t n=0;for(auto id:v)n+=executePrepared(id)?1:0;return n;}
size_t OutOfCoreRuntime::retireMany(const std::vector<TensorId>&v,Residency r){size_t n=0;for(auto id:v)n+=retireAfterExecution(id,r)?1:0;return n;}

bool OutOfCoreRuntime::pinWorkingSet(const std::vector<TensorId>&v){return pinWindow(v);}
bool OutOfCoreRuntime::unpinWorkingSet(const std::vector<TensorId>&v){return unpinWindow(v);}
bool OutOfCoreRuntime::prepareWorkingSet(const std::vector<TensorId>&v,Backend b){return prepareWindow(v,b);}
bool OutOfCoreRuntime::retireWorkingSet(const std::vector<TensorId>&v,Residency r){return retireWindow(v,r);}
bool OutOfCoreRuntime::workingSetResident(const std::vector<TensorId>&v,Residency r)const{for(auto id:v)if(residency(id)!=r)return false;return true;}
bool OutOfCoreRuntime::workingSetCoherent(const std::vector<TensorId>&v)const{return windowCoherent(v);}
size_t OutOfCoreRuntime::workingSetBytes(const std::vector<TensorId>&v)const{return windowBytes(v);}
size_t OutOfCoreRuntime::workingSetPinnedBytes(const std::vector<TensorId>&v)const{return windowPinnedBytes(v);}
size_t OutOfCoreRuntime::workingSetDirtyBytes(const std::vector<TensorId>&v)const{return windowDirtyBytes(v);}
bool OutOfCoreRuntime::flushWorkingSet(const std::vector<TensorId>&v){return flushWindow(v);}
bool OutOfCoreRuntime::patchWorkingSet(const std::vector<TensorId>&v){return patchWindow(v);}
bool OutOfCoreRuntime::reloadWorkingSet(const std::vector<TensorId>&v){return reloadWindow(v);}
bool OutOfCoreRuntime::executeWorkingSet(const std::vector<TensorId>&v,Backend b,Residency r){return executeWindow(v,b,r);}
bool OutOfCoreRuntime::canAdmitWorkingSet(const std::vector<TensorId>&v,Backend b)const{return admitWindow(v,b);}
double OutOfCoreRuntime::workingSetPressure(const std::vector<TensorId>&v,Backend b)const{auto cap=b==Backend::CPU?ramBudget():vramBudget();return cap?double(windowBytes(v))/double(cap):0.0;}

size_t OutOfCoreRuntime::windowAdditionalRAMBytes(const std::vector<TensorId>&v)const{return windowAdditionalBytes(v,Backend::CPU);}
size_t OutOfCoreRuntime::windowAdditionalVRAMBytes(const std::vector<TensorId>&v)const{return windowAdditionalBytes(v,Backend::GPU);}
size_t OutOfCoreRuntime::windowAlreadyRAMBytes(const std::vector<TensorId>&v)const{return windowResidentBytes(v,Residency::RAM);}
size_t OutOfCoreRuntime::windowAlreadyVRAMBytes(const std::vector<TensorId>&v)const{return windowResidentBytes(v,Residency::VRAM);}
size_t OutOfCoreRuntime::windowNVMeBytes(const std::vector<TensorId>&v)const{return windowResidentBytes(v,Residency::NVMe);}
size_t OutOfCoreRuntime::windowMissingCount(const std::vector<TensorId>&v)const{return windowMissingIds(v).size();}
size_t OutOfCoreRuntime::windowPinnedCount(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)n+=isPinned(id)?1:0;return n;}
size_t OutOfCoreRuntime::windowDirtyCount(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)n+=isDirty(id)?1:0;return n;}
size_t OutOfCoreRuntime::windowStorageBackedCount(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)n+=isStorageBacked(id)?1:0;return n;}
std::vector<TensorId> OutOfCoreRuntime::windowMissingIds(const std::vector<TensorId>&v)const{std::vector<TensorId>o;for(auto id:v)if(!hasTensor(id))o.push_back(id);return o;}
std::vector<TensorId> OutOfCoreRuntime::windowMaterializationIds(const std::vector<TensorId>&v,Backend b)const{std::vector<TensorId>o;for(auto id:v)if(hasTensor(id)&&additionalBytes(id,b)>0)o.push_back(id);return o;}
bool OutOfCoreRuntime::windowAllPresent(const std::vector<TensorId>&v)const{return windowMissingIds(v).empty();}
bool OutOfCoreRuntime::windowAllStorageValid(const std::vector<TensorId>&v)const{for(auto id:v)if(isStorageBacked(id)&&!validateStorageRange(id))return false;return windowAllPresent(v);}
bool OutOfCoreRuntime::windowAdmissionConsistent(const std::vector<TensorId>&v,Backend b)const{if(!windowAllPresent(v))return false;const auto n=windowAdditionalBytes(v,b);return admitWindow(v,b)==(b==Backend::GPU?reserveVRAM(n):reserveRAM(n));}
size_t OutOfCoreRuntime::windowReclaimRequired(const std::vector<TensorId>&v,Backend b)const{auto need=windowAdditionalBytes(v,b),free=b==Backend::GPU?freeVRAMBytes():freeRAMBytes();return need>free?need-free:0;}

std::vector<std::vector<TensorId>> OutOfCoreRuntime::planWindowBatches(const std::vector<TensorId>&v,Backend b)const{std::vector<std::vector<TensorId>>o;size_t p=0;while(p<v.size()){std::vector<TensorId>tail(v.begin()+p,v.end());auto x=fitWindow(tail,b);if(x.empty())break;o.push_back(x);p+=x.size();}return o;}
size_t OutOfCoreRuntime::plannedBatchCount(const std::vector<TensorId>&v,Backend b)const{return planWindowBatches(v,b).size();}
size_t OutOfCoreRuntime::plannedLargestBatchBytes(const std::vector<TensorId>&v,Backend b)const{size_t n=0;for(auto&x:planWindowBatches(v,b))n=std::max(n,windowBytes(x));return n;}
size_t OutOfCoreRuntime::plannedSmallestBatchBytes(const std::vector<TensorId>&v,Backend b)const{auto p=planWindowBatches(v,b);if(p.empty())return 0;size_t n=std::numeric_limits<size_t>::max();for(auto&x:p)n=std::min(n,windowBytes(x));return n;}
bool OutOfCoreRuntime::plannedBatchesCoverAll(const std::vector<TensorId>&v,Backend b)const{size_t n=0;for(auto&x:planWindowBatches(v,b))n+=x.size();return n==v.size();}
bool OutOfCoreRuntime::plannedBatchesFit(const std::vector<TensorId>&v,Backend b)const{for(auto&x:planWindowBatches(v,b))if(!windowFits(x,b))return false;return plannedBatchesCoverAll(v,b);}
std::vector<TensorId> OutOfCoreRuntime::plannedBatch(const std::vector<TensorId>&v,Backend b,size_t i)const{auto p=planWindowBatches(v,b);return i<p.size()?p[i]:std::vector<TensorId>{};}
bool OutOfCoreRuntime::preparePlannedBatch(const std::vector<TensorId>&v,Backend b,size_t i){auto x=plannedBatch(v,b,i);return !x.empty()&&prepareWindow(x,b);}
bool OutOfCoreRuntime::executePlannedBatch(const std::vector<TensorId>&v,Backend b,Residency r,size_t i){auto x=plannedBatch(v,b,i);return !x.empty()&&executeWindow(x,b,r);}
size_t OutOfCoreRuntime::executePlannedBatches(const std::vector<TensorId>&v,Backend b,Residency r){auto p=planWindowBatches(v,b);size_t n=0;for(auto&x:p){if(!executeWindow(x,b,r))break;++n;}return n;}
size_t OutOfCoreRuntime::plannedMaterializationBytes(const std::vector<TensorId>&v,Backend b)const{return windowAdditionalBytes(v,b);}
size_t OutOfCoreRuntime::plannedResidentReuseBytes(const std::vector<TensorId>&v,Backend b)const{auto total=windowBytes(v),add=windowAdditionalBytes(v,b);return add<=total?total-add:0;}
double OutOfCoreRuntime::plannedReuseRatio(const std::vector<TensorId>&v,Backend b)const{auto total=windowBytes(v);return total?double(plannedResidentReuseBytes(v,b))/double(total):1.0;}
bool OutOfCoreRuntime::planRequiresReclaim(const std::vector<TensorId>&v,Backend b)const{return planReclaimBytes(v,b)>0;}
size_t OutOfCoreRuntime::planReclaimBytes(const std::vector<TensorId>&v,Backend b)const{return windowReclaimRequired(v,b);}

bool OutOfCoreRuntime::abortWindow(const std::vector<TensorId>&v){return unpinWindow(v);}
bool OutOfCoreRuntime::prepareWindowChecked(const std::vector<TensorId>&v,Backend b){auto u=uniqueWindow(v);return u.size()==v.size()&&validateWindowPlan(u,b)&&prepareWindow(u,b);}
bool OutOfCoreRuntime::executeWindowChecked(const std::vector<TensorId>&v,Backend b,Residency r){auto u=uniqueWindow(v);if(u.size()!=v.size()||!prepareWindowChecked(u,b))return false;for(auto id:u)if(!executePrepared(id)){abortWindow(u);return false;}return retireWindow(u,r);}
bool OutOfCoreRuntime::validateWindowPlan(const std::vector<TensorId>&v,Backend b)const{return !v.empty()&&!windowHasDuplicates(v)&&windowAllPresent(v)&&windowAllStorageValid(v)&&uniqueWindowFits(v,b);}
bool OutOfCoreRuntime::windowHasDuplicates(const std::vector<TensorId>&v)const{std::vector<TensorId>u=v;std::sort(u.begin(),u.end());return std::adjacent_find(u.begin(),u.end())!=u.end();}
std::vector<TensorId> OutOfCoreRuntime::uniqueWindow(const std::vector<TensorId>&v)const{std::vector<TensorId>u=v;std::sort(u.begin(),u.end());u.erase(std::unique(u.begin(),u.end()),u.end());return u;}
size_t OutOfCoreRuntime::uniqueWindowBytes(const std::vector<TensorId>&v)const{return windowBytes(uniqueWindow(v));}
size_t OutOfCoreRuntime::uniqueWindowAdditionalBytes(const std::vector<TensorId>&v,Backend b)const{return windowAdditionalBytes(uniqueWindow(v),b);}
bool OutOfCoreRuntime::uniqueWindowFits(const std::vector<TensorId>&v,Backend b)const{auto n=uniqueWindowAdditionalBytes(v,b);return n!=std::numeric_limits<size_t>::max()&&(b==Backend::GPU?reserveVRAM(n):reserveRAM(n));}
bool OutOfCoreRuntime::windowPinnedExactly(const std::vector<TensorId>&v)const{for(auto id:v)if(!isPinned(id))return false;return true;}
bool OutOfCoreRuntime::windowReadyForExecution(const std::vector<TensorId>&v,Backend b)const{auto want=b==Backend::GPU?Residency::VRAM:Residency::RAM;for(auto id:v)if(!isPinned(id)||residency(id)!=want||!coherent(id))return false;return !v.empty();}
bool OutOfCoreRuntime::windowRetiredTo(const std::vector<TensorId>&v,Residency r)const{for(auto id:v)if(isPinned(id)||residency(id)!=r)return false;return true;}
size_t OutOfCoreRuntime::windowInvalidTensorCount(const std::vector<TensorId>&v)const{return windowInvalidTensorIds(v).size();}
std::vector<TensorId> OutOfCoreRuntime::windowInvalidTensorIds(const std::vector<TensorId>&v)const{std::vector<TensorId>o;for(auto id:v)if(!hasTensor(id)||!validateTensor(id))o.push_back(id);return o;}
bool OutOfCoreRuntime::certifyWindowState(const std::vector<TensorId>&v,Backend b)const{return !v.empty()&&!windowHasDuplicates(v)&&windowInvalidTensorIds(v).empty()&&windowAdmissionConsistent(v,b)&&validateAccounting()&&validateBudgets();}

bool OutOfCoreRuntime::canRetire(TensorId id,Residency r)const{if(!hasTensor(id))return false;if(r==Residency::NVMe)return isStorageBacked(id)&&storageReady()&&validateStorageRange(id)&&(!isDirty(id)||canPersist(id));return r==Residency::RAM||r==Residency::VRAM;}
bool OutOfCoreRuntime::canRetireWindow(const std::vector<TensorId>&v,Residency r)const{for(auto id:v)if(!canRetire(id,r))return false;return true;}
size_t OutOfCoreRuntime::retirementPersistBytes(const std::vector<TensorId>&v,Residency r)const{if(r!=Residency::NVMe)return 0;size_t n=0;for(auto id:v)if(isDirty(id)&&canRetire(id,r)){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::retirementBlockedCount(const std::vector<TensorId>&v,Residency r)const{return retirementBlockedIds(v,r).size();}
std::vector<TensorId> OutOfCoreRuntime::retirementBlockedIds(const std::vector<TensorId>&v,Residency r)const{std::vector<TensorId>o;for(auto id:v)if(!canRetire(id,r))o.push_back(id);return o;}
bool OutOfCoreRuntime::persistWindowForRetirement(const std::vector<TensorId>&v,Residency r){if(r!=Residency::NVMe)return true;for(auto id:v)if(isDirty(id)&&!flushDirty(id))return false;return true;}
bool OutOfCoreRuntime::retireWindowChecked(const std::vector<TensorId>&v,Residency r){if(!canRetireWindow(v,r)||!persistWindowForRetirement(v,r))return false;return retireWindow(v,r);}
bool OutOfCoreRuntime::windowCleanForNVMe(const std::vector<TensorId>&v)const{for(auto id:v)if(isDirty(id))return false;return true;}
bool OutOfCoreRuntime::windowStorageReadyForNVMe(const std::vector<TensorId>&v)const{for(auto id:v)if(!isStorageBacked(id)||!validateStorageRange(id))return false;return storageReady();}
size_t OutOfCoreRuntime::windowUnbackedDirtyBytes(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&isDirty(id)&&!isStorageBacked(id)){const auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::windowBackedDirtyBytes(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&isDirty(id)&&isStorageBacked(id)){const auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
bool OutOfCoreRuntime::canAbortWithoutLoss(const std::vector<TensorId>&v)const{return !v.empty()&&!windowHasDuplicates(v)&&windowAllPresent(v)&&windowAccountingValid(v)&&windowFullyCoherent(v);}
bool OutOfCoreRuntime::abortWindowChecked(const std::vector<TensorId>&v){if(!canAbortWithoutLoss(v))return false;return unpinWindow(v);}
bool OutOfCoreRuntime::executeWindowDurable(const std::vector<TensorId>&v,Backend b,Residency r){if(v.empty()||windowHasDuplicates(v)||!prepareWindowChecked(v,b))return false;for(auto id:v)if(!executePrepared(id)){unpinWindow(v);return false;}return retireWindowChecked(v,r);}
bool OutOfCoreRuntime::certifyRetirement(const std::vector<TensorId>&v,Residency r)const{return windowRetiredTo(v,r)&&windowInvalidTensorIds(v).empty()&&validateAccounting()&&validateBudgets();}

size_t OutOfCoreRuntime::prefetchMaterializationWindow(const std::vector<TensorId>&v,Backend b){auto x=windowMaterializationIds(v,b);return b==Backend::GPU?prefetchGPU(x):prefetchCPU(x);}
size_t OutOfCoreRuntime::prefetchReuseWindow(const std::vector<TensorId>&v,Backend b){size_t n=0;for(auto id:v)if(additionalBytes(id,b)==0)n+=touch(id)?1:0;return n;}
bool OutOfCoreRuntime::prefetchWindowChecked(const std::vector<TensorId>&v,Backend b){if(!windowAllPresent(v)||!ensureWindowBudget(v,b))return false;const auto need=windowMaterializationIds(v,b);return (b==Backend::GPU?prefetchGPU(need):prefetchCPU(need))==need.size();}
std::vector<TensorId> OutOfCoreRuntime::nextWindow(const std::vector<TensorId>&v,size_t p,size_t n)const{if(p>=v.size()||n==0)return {};const auto e=p+std::min(n,v.size()-p);return std::vector<TensorId>(v.begin()+p,v.begin()+e);}
std::vector<TensorId> OutOfCoreRuntime::lookaheadWindow(const std::vector<TensorId>&v,size_t p,size_t n)const{return nextWindow(v,p+std::min<size_t>(1,v.size()-std::min(p,v.size())),n);}
bool OutOfCoreRuntime::prepareLookahead(const std::vector<TensorId>&v,size_t p,size_t n,Backend b){auto x=lookaheadWindow(v,p,n);return x.empty()||prefetchWindowChecked(x,b);}
size_t OutOfCoreRuntime::materializedLookaheadBytes(const std::vector<TensorId>&v,size_t p,size_t n,Backend b)const{return windowAdditionalBytes(lookaheadWindow(v,p,n),b);}
size_t OutOfCoreRuntime::reusableLookaheadBytes(const std::vector<TensorId>&v,size_t p,size_t n,Backend b)const{const auto x=lookaheadWindow(v,p,n);const size_t t=windowBytes(x),a=windowAdditionalBytes(x,b);return a<=t?t-a:0;}
double OutOfCoreRuntime::lookaheadReuseRatio(const std::vector<TensorId>&v,size_t p,size_t n,Backend b)const{const auto x=lookaheadWindow(v,p,n);const size_t t=windowBytes(x);return t?double(reusableLookaheadBytes(v,p,n,b))/double(t):1.0;}
bool OutOfCoreRuntime::lookaheadFits(const std::vector<TensorId>&v,size_t p,size_t n,Backend b)const{return admitWindow(lookaheadWindow(v,p,n),b);}
size_t OutOfCoreRuntime::lookaheadReclaimBytes(const std::vector<TensorId>&v,size_t p,size_t n,Backend b)const{return windowReclaimRequired(lookaheadWindow(v,p,n),b);}
size_t OutOfCoreRuntime::adaptiveLookahead(const std::vector<TensorId>&v,size_t p,size_t requested,Backend b)const{for(size_t n=requested;n>0;--n)if(lookaheadFits(v,p,n,b))return n;return 0;}
bool OutOfCoreRuntime::prepareAdaptiveLookahead(const std::vector<TensorId>&v,size_t p,size_t requested,Backend b){auto n=adaptiveLookahead(v,p,requested,b);return n==0||prepareLookahead(v,p,n,b);}
size_t OutOfCoreRuntime::advanceSequentialWindow(const std::vector<TensorId>&v,size_t p,size_t requested,Backend b,Residency r){auto x=nextWindow(v,p,requested);if(x.empty())return 0;size_t done=0;for(auto id:x){if(!prepareForExecution(id,b)||!executePrepared(id)||!retireAfterExecution(id,r))break;++done;}return done;}
bool OutOfCoreRuntime::certifyLookahead(const std::vector<TensorId>&v,size_t p,size_t n,Backend b)const{auto x=lookaheadWindow(v,p,n);return x.empty()||(!windowHasDuplicates(x)&&windowAllPresent(x)&&windowAdmissionConsistent(x,b));}

size_t OutOfCoreRuntime::windowRAMBytes(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&residency(id)==Residency::RAM){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::windowVRAMBytes(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&residency(id)==Residency::VRAM){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::windowResidentBytes(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&residency(id)!=Residency::None){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::windowCleanBytes(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&!isDirty(id)){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::windowDirtyBytesExact(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&isDirty(id)){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::windowPinnedBytesExact(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&isPinned(id)){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::windowStorageBackedBytes(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&isStorageBacked(id)){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::windowCoherentBytes(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&coherent(id)){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::windowExecutableCount(const std::vector<TensorId>&v,Backend b)const{size_t n=0;for(auto id:v)n+=hasTensor(id)&&canExecute(id,b)?1:0;return n;}
size_t OutOfCoreRuntime::windowAdmittedCount(const std::vector<TensorId>&v,Backend b)const{size_t n=0;for(auto id:v)n+=hasTensor(id)&&admit(id,b)?1:0;return n;}
bool OutOfCoreRuntime::windowAccountingValid(const std::vector<TensorId>&v)const{for(auto id:v)if(!hasTensor(id)||!validateTensor(id))return false;return validateAccounting()&&validateBudgets();}
bool OutOfCoreRuntime::windowPersistenceReady(const std::vector<TensorId>&v)const{for(auto id:v)if(!hasTensor(id)||(isDirty(id)&&!canPersist(id)))return false;return true;}
bool OutOfCoreRuntime::windowFullyCoherent(const std::vector<TensorId>&v)const{for(auto id:v)if(!hasTensor(id)||!coherent(id))return false;return true;}
bool OutOfCoreRuntime::windowFullyExecutable(const std::vector<TensorId>&v,Backend b)const{return windowExecutableCount(v,b)==v.size();}
bool OutOfCoreRuntime::windowFullyAdmitted(const std::vector<TensorId>&v,Backend b)const{return windowAdmittedCount(v,b)==v.size();}

bool OutOfCoreRuntime::invariantNoDirtyNVMe()const{return dirtyNVMeCount()==0;}
bool OutOfCoreRuntime::invariantDeviceResidency()const{std::lock_guard<std::mutex>l(mutex_);size_t bytes=0;for(const auto&kv:tensors_){const bool has=static_cast<bool>(kv.second.deviceBuffer);if(has!=(kv.second.residency==Residency::VRAM))return false;if(has){const auto z=kv.second.deviceBuffer->size();if(z!=kv.second.descriptor.size||z>SIZE_MAX-bytes)return false;bytes+=z;}}return bytes==vramUsed_;}
bool OutOfCoreRuntime::invariantStorageRanges()const{return invalidStorageRangeCount()==0;}
bool OutOfCoreRuntime::invariantPinnedTensorsPresent()const{std::lock_guard<std::mutex>l(mutex_);for(const auto&kv:tensors_)if(kv.second.pinned&&kv.second.residency==Residency::None)return false;return true;}
bool OutOfCoreRuntime::invariantBudgets()const{return validateBudgets();}
bool OutOfCoreRuntime::invariantAccounting()const{return validateAccounting();}
bool OutOfCoreRuntime::invariantPatchTargets()const{return invalidPatchTargetCount()==0;}
size_t OutOfCoreRuntime::invalidStorageRangeCount()const{size_t n=0;for(auto id:tensorIds())if(isStorageBacked(id)&&!validateStorageRange(id))++n;return n;}
size_t OutOfCoreRuntime::dirtyNVMeCount()const{size_t n=0;for(auto id:residentTensorIds(Residency::NVMe))if(isDirty(id))++n;return n;}
size_t OutOfCoreRuntime::orphanDeviceBufferCount()const{size_t n=0;for(auto id:tensorIds())if(hasDeviceBuffer(id)!=(residency(id)==Residency::VRAM))++n;return n;}
size_t OutOfCoreRuntime::invalidPatchTargetCount()const{std::lock_guard<std::mutex>l(mutex_);size_t n=0;for(const auto&kv:patches_){const auto ti=tensors_.find(kv.second.tensor);if(ti==tensors_.end()||kv.second.offset>ti->second.descriptor.size||kv.second.data.size()>ti->second.descriptor.size-kv.second.offset)++n;}return n;}
size_t OutOfCoreRuntime::overBudgetBytes()const{size_t n=0;auto ru=ramUsed(),rb=ramBudget(),vu=vramUsed(),vb=vramBudget();if(rb&&ru>rb)n+=ru-rb;if(vb&&vu>vb)n+=vu-vb;return n;}
bool OutOfCoreRuntime::runtimeCoherent()const{return invariantDeviceResidency()&&invariantAccounting()&&invariantBudgets()&&invariantPatchTargets()&&invariantPinnedTensorsPresent()&&invalidStorageRangeCount()==0&&orphanDeviceBufferCount()==0;}
bool OutOfCoreRuntime::runtimeDurable()const{return dirtyCount()==0&&invariantNoDirtyNVMe()&&invariantStorageRanges()&&windowAllDirtyPersistable(tensorIds());}
bool OutOfCoreRuntime::certifyRuntimeState()const{return runtimeCoherent()&&runtimeDurable()&&overBudgetBytes()==0&&validateAllTensors()&&invalidPatchTargetCount()==0;}

size_t OutOfCoreRuntime::dirtyBytes(Residency r)const{size_t n=0;for(auto id:residentTensorIds(r))if(isDirty(id)){const auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::pinnedCount(Residency r)const{size_t n=0;for(auto id:residentTensorIds(r))n+=isPinned(id)?1:0;return n;}
size_t OutOfCoreRuntime::storageBackedCount(Residency r)const{size_t n=0;for(auto id:residentTensorIds(r))n+=isStorageBacked(id)?1:0;return n;}
size_t OutOfCoreRuntime::storageBackedBytes(Residency r)const{size_t n=0;for(auto id:residentTensorIds(r))if(isStorageBacked(id)){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::invalidTensorCount()const{return invalidTensorIds().size();}
std::vector<TensorId> OutOfCoreRuntime::invalidTensorIds()const{std::vector<TensorId>v;for(auto id:tensorIds())if(!validateTensor(id))v.push_back(id);return v;}
std::vector<TensorId> OutOfCoreRuntime::nonExecutableTensorIds(Backend b)const{std::vector<TensorId>v;for(auto id:tensorIds())if(!canExecute(id,b))v.push_back(id);return v;}
std::vector<TensorId> OutOfCoreRuntime::incoherentTensorIds()const{std::vector<TensorId>v;for(auto id:tensorIds())if(!coherent(id))v.push_back(id);return v;}
std::vector<TensorId> OutOfCoreRuntime::unbackedDirtyTensorIds()const{std::vector<TensorId>v;for(auto id:dirtyTensorIds())if(!isStorageBacked(id))v.push_back(id);return v;}
std::vector<TensorId> OutOfCoreRuntime::backedDirtyTensorIds()const{std::vector<TensorId>v;for(auto id:dirtyTensorIds())if(isStorageBacked(id))v.push_back(id);return v;}
std::vector<TensorId> OutOfCoreRuntime::orphanDeviceBufferIds()const{std::vector<TensorId>v;for(auto id:tensorIds())if(hasDeviceBuffer(id)!=(residency(id)==Residency::VRAM))v.push_back(id);return v;}
std::vector<PatchId> OutOfCoreRuntime::orphanPatchIds()const{std::vector<PatchId>v;for(auto id:patchIds()){const auto tensor=patchTensor(id),offset=patchOffset(id),bytes=patchSize(id),total=tensorSize(tensor);if(!hasTensor(tensor)||offset>total||bytes>total-offset)v.push_back(id);}return v;}
size_t OutOfCoreRuntime::patchBytes()const{size_t n=0;for(auto id:patchIds()){const auto z=patchSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::dirtyStorageBackedBytes()const{return windowBackedDirtyBytes(dirtyTensorIds());}
size_t OutOfCoreRuntime::dirtyUnbackedBytes()const{return windowUnbackedDirtyBytes(dirtyTensorIds());}

std::vector<TensorId> OutOfCoreRuntime::reclaimCandidates(Residency r,bool cleanFirst)const{auto v=lruOrder(r);std::stable_partition(v.begin(),v.end(),[&](TensorId id){return cleanFirst?!isDirty(id):isDirty(id);});v.erase(std::remove_if(v.begin(),v.end(),[&](TensorId id){if(isPinned(id))return true;const auto bytes=tensorSize(id);if(r==Residency::RAM)return !isStorageBacked(id)||!storageReady()||!validateStorageRange(id)||(isDirty(id)&&!canPersist(id));if(r==Residency::VRAM){const bool canDemote=bytes<=freeRAMBytes();const bool canSpill=isStorageBacked(id)&&storageReady()&&validateStorageRange(id)&&(!isDirty(id)||canPersist(id));return !canDemote&&!canSpill;}return true;}),v.end());return v;}
std::vector<TensorId> OutOfCoreRuntime::dirtyReclaimCandidates(Residency r)const{auto v=reclaimCandidates(r,false);v.erase(std::remove_if(v.begin(),v.end(),[&](TensorId id){return !isDirty(id);}),v.end());return v;}
std::vector<TensorId> OutOfCoreRuntime::cleanReclaimCandidates(Residency r)const{auto v=reclaimCandidates(r,true);v.erase(std::remove_if(v.begin(),v.end(),[&](TensorId id){return isDirty(id);}),v.end());return v;}
size_t OutOfCoreRuntime::reclaimCandidateBytes(Residency r,bool c)const{size_t n=0;for(auto id:reclaimCandidates(r,c)){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
size_t OutOfCoreRuntime::reclaimCandidateCount(Residency r,bool c)const{return reclaimCandidates(r,c).size();}
size_t OutOfCoreRuntime::reclaimableRAMBytes(bool c)const{return reclaimCandidateBytes(Residency::RAM,c);}
size_t OutOfCoreRuntime::reclaimableVRAMBytes(bool c)const{return reclaimCandidateBytes(Residency::VRAM,c);}
size_t OutOfCoreRuntime::requiredRAMReclaim(size_t n)const{return n>freeRAMBytes()?n-freeRAMBytes():0;}
size_t OutOfCoreRuntime::requiredVRAMReclaim(size_t n)const{return n>freeVRAMBytes()?n-freeVRAMBytes():0;}
bool OutOfCoreRuntime::canReclaimRAM(size_t n)const{return reclaimableRAMBytes(true)>=requiredRAMReclaim(n);}
bool OutOfCoreRuntime::canReclaimVRAM(size_t n)const{return reclaimableVRAMBytes(true)>=requiredVRAMReclaim(n);}
size_t OutOfCoreRuntime::reclaimRAMCandidates(size_t n,bool c){size_t freed=0;for(auto id:reclaimCandidates(Residency::RAM,c)){if(freed>=n)break;auto z=tensorSize(id);if(persistAndDemote(id,Residency::NVMe))freed+=z;}return freed;}
size_t OutOfCoreRuntime::reclaimVRAMCandidates(size_t n,bool c){size_t freed=0;for(auto id:reclaimCandidates(Residency::VRAM,c)){if(freed>=n)break;auto z=tensorSize(id);const bool ok=z<=freeRAMBytes()?demoteToRAM(id):persistAndDemote(id,Residency::NVMe);if(ok){if(z>SIZE_MAX-freed)return SIZE_MAX;freed+=z;}}return freed;}
bool OutOfCoreRuntime::pressurePolicyCanSatisfyTargets()const{return reclaimableRAMBytes(true)>=ramOverTargetBytes()&&reclaimableVRAMBytes(true)>=vramOverTargetBytes();}
size_t OutOfCoreRuntime::pressurePolicyBlockedBytes()const{const auto rr=ramOverTargetBytes(),vr=vramOverTargetBytes(),rc=reclaimableRAMBytes(true),vc=reclaimableVRAMBytes(true);const auto rb=rr>rc?rr-rc:0,vb=vr>vc?vr-vc:0;return vb>SIZE_MAX-rb?SIZE_MAX:rb+vb;}

size_t OutOfCoreRuntime::windowInvalidStorageCount(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(!hasTensor(id)||(isStorageBacked(id)&&(!storageReady()||!validateStorageRange(id))))++n;return n;}
size_t OutOfCoreRuntime::windowOrphanDeviceCount(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(!hasTensor(id)||hasDeviceBuffer(id)!=(residency(id)==Residency::VRAM))++n;return n;}
size_t OutOfCoreRuntime::windowUnbackedDirtyCount(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&isDirty(id)&&!isStorageBacked(id))++n;return n;}
size_t OutOfCoreRuntime::windowBackedDirtyCount(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&isDirty(id)&&isStorageBacked(id))++n;return n;}
size_t OutOfCoreRuntime::windowInvalidPatchCount(const std::vector<TensorId>&v)const{size_t n=0;for(auto p:patchIds()){const auto t=patchTensor(p);if(std::find(v.begin(),v.end(),t)==v.end())continue;const auto off=patchOffset(p),bytes=patchSize(p),total=tensorSize(t);if(!hasTensor(t)||off>total||bytes>total-off)++n;}return n;}
bool OutOfCoreRuntime::windowCanRetire(const std::vector<TensorId>&v,Residency r)const{return !v.empty()&&!windowHasDuplicates(v)&&canRetireWindow(v,r);}
size_t OutOfCoreRuntime::windowRetirementBlockedCount(const std::vector<TensorId>&v,Residency r)const{return retirementBlockedCount(v,r);}
size_t OutOfCoreRuntime::windowRetirementPersistBytes(const std::vector<TensorId>&v,Residency r)const{return retirementPersistBytes(v,r);}
bool OutOfCoreRuntime::windowCanAbortSafely(const std::vector<TensorId>&v)const{return !windowHasDuplicates(v)&&canAbortWithoutLoss(v);}
bool OutOfCoreRuntime::windowCanExecuteSafely(const std::vector<TensorId>&v,Backend b)const{return !v.empty()&&!windowHasDuplicates(v)&&windowAllPresent(v)&&windowInvalidPatchCount(v)==0&&windowFullyExecutable(v,b)&&windowAdmissionConsistent(v,b)&&validateAccounting()&&validateBudgets();}
bool OutOfCoreRuntime::windowCanPersistSafely(const std::vector<TensorId>&v)const{return !v.empty()&&windowAllStorageRangesValid(v)&&windowAllDirtyPersistable(v)&&windowPersistenceReady(v);}
bool OutOfCoreRuntime::windowCanReclaimSafely(const std::vector<TensorId>&v)const{return !v.empty()&&!windowHasDuplicates(v)&&windowAllPresent(v)&&canRetireWindow(v,Residency::NVMe)&&windowAllDirtyPersistable(v);}
bool OutOfCoreRuntime::validateRuntimeBeforeExecution(const std::vector<TensorId>&v,Backend b)const{return !v.empty()&&!windowHasDuplicates(v)&&windowAllPresent(v)&&windowFullyExecutable(v,b)&&windowAdmissionConsistent(v,b)&&windowAccountingValid(v)&&validateBudgets()&&runtimeCoherent();}
bool OutOfCoreRuntime::validateRuntimeAfterExecution(const std::vector<TensorId>&v,Residency r)const{return certifyRetirement(v,r)&&runtimeCoherent();}
bool OutOfCoreRuntime::validateRuntimeForShutdown()const{return certifyRuntimeState()&&dirtyCount()==0&&pinnedCount()==0;}

bool OutOfCoreRuntime::retireWindowPreflight(const std::vector<TensorId>&v,Residency r)const{return !v.empty()&&!windowHasDuplicates(v)&&windowAllPresent(v)&&canRetireWindow(v,r)&&windowAllDirtyPersistable(v);}
bool OutOfCoreRuntime::retireWindowCommit(const std::vector<TensorId>&v,Residency r){if(!retireWindowPreflight(v,r))return false;return retireWindow(v,r);}
bool OutOfCoreRuntime::windowAllUnpinned(const std::vector<TensorId>&v)const{for(auto id:v)if(!hasTensor(id)||isPinned(id))return false;return true;}
bool OutOfCoreRuntime::windowAllPinned(const std::vector<TensorId>&v)const{if(v.empty())return false;for(auto id:v)if(!hasTensor(id)||!isPinned(id))return false;return true;}
size_t OutOfCoreRuntime::windowPinnedCountExact(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)n+=hasTensor(id)&&isPinned(id)?1:0;return n;}
size_t OutOfCoreRuntime::windowUnpinnedCountExact(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)n+=hasTensor(id)&&!isPinned(id)?1:0;return n;}
size_t OutOfCoreRuntime::windowDirtyStorageBytes(const std::vector<TensorId>&v)const{return windowBackedDirtyBytes(v);}
size_t OutOfCoreRuntime::windowDirtyUnbackedBytes(const std::vector<TensorId>&v)const{return windowUnbackedDirtyBytes(v);}
size_t OutOfCoreRuntime::windowDirtyPersistableCount(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)n+=hasTensor(id)&&isDirty(id)&&canPersist(id)?1:0;return n;}
size_t OutOfCoreRuntime::windowDirtyUnpersistableCount(const std::vector<TensorId>&v)const{size_t n=0;for(auto id:v)n+=hasTensor(id)&&isDirty(id)&&!canPersist(id)?1:0;return n;}
bool OutOfCoreRuntime::windowAllDirtyPersistable(const std::vector<TensorId>&v)const{for(auto id:v)if(!hasTensor(id)||(isDirty(id)&&!canPersist(id)))return false;return true;}
bool OutOfCoreRuntime::windowAllStorageRangesValid(const std::vector<TensorId>&v)const{return !v.empty()&&windowAllPresent(v)&&windowInvalidStorageCount(v)==0;}
bool OutOfCoreRuntime::windowAllRetired(const std::vector<TensorId>&v,Residency r)const{return windowRetiredTo(v,r);}
bool OutOfCoreRuntime::windowRetirementAtomicPreconditions(const std::vector<TensorId>&v,Residency r)const{return retireWindowPreflight(v,r)&&validateAccounting()&&validateBudgets();}
bool OutOfCoreRuntime::certifyWindowRetirement(const std::vector<TensorId>&v,Residency r)const{return !v.empty()&&!windowHasDuplicates(v)&&windowAllRetired(v,r)&&windowAllUnpinned(v)&&windowInvalidTensorCount(v)==0&&windowInvalidPatchCount(v)==0&&windowOrphanDeviceCount(v)==0&&validateAccounting()&&validateBudgets();}

std::vector<TensorId> OutOfCoreRuntime::reclaimPlan(Residency r,size_t target,bool cleanFirst)const{auto v=reclaimCandidates(r,cleanFirst);if(r==Residency::VRAM){v=lruOrder(r);std::stable_partition(v.begin(),v.end(),[&](TensorId id){return cleanFirst?!isDirty(id):isDirty(id);});v.erase(std::remove_if(v.begin(),v.end(),[&](TensorId id){return isPinned(id);}),v.end());}std::vector<TensorId>o;size_t n=0;for(auto id:v){if(n>=target)break;auto z=tensorSize(id);if(z>SIZE_MAX-n)break;o.push_back(id);n+=z;}return o;}
size_t OutOfCoreRuntime::reclaimPlanBytes(Residency r,size_t t,bool c)const{size_t n=0;for(auto id:reclaimPlan(r,t,c)){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
bool OutOfCoreRuntime::reclaimPlanSatisfies(Residency r,size_t t,bool c)const{return reclaimPlanBytes(r,t,c)>=t;}
bool OutOfCoreRuntime::validateReclaimPlan(const std::vector<TensorId>&v,Residency r)const{if(v.empty()||windowHasDuplicates(v))return false;for(auto id:v){if(!hasTensor(id)||residency(id)!=r||isPinned(id))return false;const auto bytes=tensorSize(id);if(r==Residency::RAM&&(!isStorageBacked(id)||!storageReady()||!validateStorageRange(id)||(isDirty(id)&&!canPersist(id))))return false;if(r==Residency::VRAM&&!hasDeviceBuffer(id))return false;if(r==Residency::VRAM&&bytes>freeRAMBytes()&&(!isStorageBacked(id)||!storageReady()||!validateStorageRange(id)||(isDirty(id)&&!canPersist(id))))return false;}return true;}
size_t OutOfCoreRuntime::reclaimPlanPinnedCount(const std::vector<TensorId>&v)const{return windowPinnedCountExact(v);}
size_t OutOfCoreRuntime::reclaimPlanDirtyCount(const std::vector<TensorId>&v)const{return windowDirtyCount(v);}
size_t OutOfCoreRuntime::reclaimPlanUnpersistableCount(const std::vector<TensorId>&v)const{return windowDirtyUnpersistableCount(v);}
size_t OutOfCoreRuntime::reclaimPlanStorageBytes(const std::vector<TensorId>&v)const{return windowStorageBackedBytes(v);}
bool OutOfCoreRuntime::executeRAMReclaimPlan(const std::vector<TensorId>&v){if(!validateReclaimPlan(v,Residency::RAM))return false;for(auto id:v)if(!persistAndDemote(id,Residency::NVMe))return false;return true;}
bool OutOfCoreRuntime::executeVRAMReclaimPlan(const std::vector<TensorId>&v){if(!validateReclaimPlan(v,Residency::VRAM))return false;for(auto id:v){const auto n=tensorSize(id);const bool ok=n<=freeRAMBytes()?demoteToRAM(id):persistAndDemote(id,Residency::NVMe);if(!ok)return false;}return true;}
size_t OutOfCoreRuntime::reclaimRAMPlan(size_t t,bool c){auto v=reclaimPlan(Residency::RAM,t,c);const auto bytes=reclaimPlanBytes(Residency::RAM,t,c);return executeRAMReclaimPlan(v)?bytes:0;}
size_t OutOfCoreRuntime::reclaimVRAMPlan(size_t t,bool c){auto v=reclaimPlan(Residency::VRAM,t,c);const auto bytes=reclaimPlanBytes(Residency::VRAM,t,c);return executeVRAMReclaimPlan(v)?bytes:0;}
size_t OutOfCoreRuntime::reclaimPlanActualBytes(const std::vector<TensorId>&v,Residency r)const{size_t n=0;for(auto id:v)if(hasTensor(id)&&residency(id)!=r){auto z=tensorSize(id);if(z>SIZE_MAX-n)return SIZE_MAX;n+=z;}return n;}
bool OutOfCoreRuntime::pressureTargetsCanBeReached()const{return pressurePolicyCanSatisfyTargets();}
bool OutOfCoreRuntime::certifyPressureTargets()const{return pressureTargetsSatisfied()&&validateAccounting()&&validateBudgets();}

bool OutOfCoreRuntime::executionWindowPreflight(const std::vector<TensorId>&v,Backend b)const{return validateRuntimeBeforeExecution(v,b)&&canAbortWithoutLoss(v);}
bool OutOfCoreRuntime::executionWindowPostflight(const std::vector<TensorId>&v,Backend b)const{return executionWindowAllResident(v,b)&&executionWindowAllCoherent(v)&&windowAccountingValid(v)&&validateAccounting()&&validateBudgets();}
bool OutOfCoreRuntime::executionWindowCommit(const std::vector<TensorId>&v,Backend b,Residency r){if(!executionWindowPreflight(v,b))return false;if(!executeWindowDurable(v,b,r))return false;return certifyWindowRetirement(v,r);}
size_t OutOfCoreRuntime::executeWindowCompletedCount(const std::vector<TensorId>&v,Backend b){size_t n=0;for(auto id:v)n+=hasTensor(id)&&canExecute(id,b)?1:0;return n;}
size_t OutOfCoreRuntime::executeWindowFailedCount(const std::vector<TensorId>&v,Backend b){const auto ready=executeWindowCompletedCount(v,b);return v.size()>=ready?v.size()-ready:0;}
std::vector<TensorId> OutOfCoreRuntime::executionWindowBlockedIds(const std::vector<TensorId>&v,Backend b)const{std::vector<TensorId>o;for(auto id:v)if(!hasTensor(id)||!canExecute(id,b)||!validateTensor(id))o.push_back(id);return o;}
std::vector<TensorId> OutOfCoreRuntime::executionWindowIncoherentIds(const std::vector<TensorId>&v)const{std::vector<TensorId>o;for(auto id:v)if(!hasTensor(id)||!coherent(id)||!validateTensor(id))o.push_back(id);return o;}
std::vector<TensorId> OutOfCoreRuntime::executionWindowUnpersistableIds(const std::vector<TensorId>&v)const{std::vector<TensorId>o;for(auto id:v)if(!hasTensor(id)||(isDirty(id)&&!canPersist(id)))o.push_back(id);return o;}
bool OutOfCoreRuntime::executionWindowAllResident(const std::vector<TensorId>&v,Backend b)const{const auto want=preferredResidency(b);if(v.empty()||windowHasDuplicates(v))return false;for(auto id:v)if(!hasTensor(id)||residency(id)!=want)return false;return true;}
bool OutOfCoreRuntime::executionWindowAllCoherent(const std::vector<TensorId>&v)const{return !v.empty()&&!windowHasDuplicates(v)&&windowAllPresent(v)&&windowFullyCoherent(v)&&windowInvalidPatchCount(v)==0&&windowOrphanDeviceCount(v)==0;}
bool OutOfCoreRuntime::executionWindowAllPinned(const std::vector<TensorId>&v)const{return !v.empty()&&!windowHasDuplicates(v)&&windowAllPinned(v);}
bool OutOfCoreRuntime::executionWindowWithinBudget(const std::vector<TensorId>&v,Backend b)const{return !v.empty()&&!windowHasDuplicates(v)&&windowAllPresent(v)&&admitWindow(v,b)&&validateAccounting()&&validateBudgets();}
size_t OutOfCoreRuntime::executionWindowRequiredBytes(const std::vector<TensorId>&v,Backend b)const{return windowAdditionalBytes(v,b);}
size_t OutOfCoreRuntime::executionWindowReclaimBytes(const std::vector<TensorId>&v,Backend b)const{return windowReclaimRequired(v,b);}
bool OutOfCoreRuntime::certifyExecutionWindow(const std::vector<TensorId>&v,Backend b)const{return executionWindowAllResident(v,b)&&executionWindowAllCoherent(v)&&executionWindowWithinBudget(v,b)&&windowAccountingValid(v)&&runtimeCoherent();}

} // namespace rawrxd
