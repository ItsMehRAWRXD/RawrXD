// ============================================================================
// OutOfCoreRuntime.hpp — Stub header for OutOfCoreRuntime base class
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

// Minimal stub types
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
    virtual bool valid() const { return false; }
    virtual bool read(uint64_t, uint8_t*, size_t) { return false; }
};

class FileStorage : public Storage {
public:
    explicit FileStorage(const std::string& path) {
        std::error_code ec;
        if(!std::filesystem::is_regular_file(path,ec)||ec) return;
        file_.open(path,std::ios::binary|std::ios::ate);
        if(!file_) return;
        const auto end=file_.tellg();
        if(end<std::streampos(0)) return;
        bytes_=static_cast<uint64_t>(static_cast<std::streamoff>(end)); valid_=true;
    }
    bool valid() const override { return valid_; }
    bool read(uint64_t offset,uint8_t* out,size_t bytes) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if(!valid_||!out||!bytes||offset>bytes_||bytes>bytes_-offset) return false;
        file_.clear(); file_.seekg(static_cast<std::streamoff>(offset));
        if(!file_) return false;
        size_t done=0;
        while(done<bytes) {
            const auto chunk=(std::min)(bytes-done,size_t{1024*1024});
            file_.read(reinterpret_cast<char*>(out+done),static_cast<std::streamsize>(chunk));
            if(!file_||file_.gcount()!=static_cast<std::streamsize>(chunk)) return false;
            done+=chunk;
        }
        return true;
    }
private:
    mutable std::mutex mutex_;
    std::ifstream file_;
    uint64_t bytes_=0;
    bool valid_=false;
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
        } catch (...) {
            // Allocation or source-read exceptions must not publish a tensor.
            return 0;
        }
    }
    // Reconstruct from immutable storage, not the already modified tensor.
    // Charge the staging buffer against the same RAM ceiling during replay.
    bool restoreFileTensor(TensorId id) {
        std::lock_guard<std::mutex> lock(mutex_);
        try { return restoreFileTensorLocked(id); }
        catch (...) { return false; }
    }
    bool hasTensor(TensorId id) const;
    ResidencyLease acquire(TensorId id, Backend backend);
    bool execute(TensorId id);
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
        Residency residency = Residency::None;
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
};

} // namespace rawrxd
