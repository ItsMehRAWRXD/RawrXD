//=============================================================================
// Deep2TensorProvider.hpp — ModelGenie tensor ownership contract
//=============================================================================
// Splits tensor *identity/metadata* from *physical payload access* so a model's
// full tensor directory can be exposed while payload residency stays bounded.
//
//   ResidentMapped  -> existing behaviour: TensorDescriptor::resident is a
//                      permanently-mapped pointer (ordinary ModelGenie path,
//                      unchanged).
//   ProviderBacked  -> metadata resident; payload fetched on demand through a
//                      TensorProvider into bounded scratch (REAP / REAPSELF /
//                      Q11_GK / huge sharded models).
//
// No third-party dependencies. Standard C++20 only. Header-only.
//=============================================================================
#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cstdio>
#include <string>
#include <vector>
#include <limits>
#include "../vwa/VwaPhysical.hpp"

namespace RawrXD {
namespace Deep2 {

// ---------------------------------------------------------------------------
// Storage mode
// ---------------------------------------------------------------------------
enum class TensorStorageMode : uint8_t {
    ResidentMapped = 0,  // resident pointer valid for the mapping lifetime
    ProviderBacked = 1,  // payload read on demand via a TensorProvider
};

// ---------------------------------------------------------------------------
// Physical location of a tensor payload inside one shard.
// `offset` is absolute within the shard file; `bytes` is the payload length.
// ---------------------------------------------------------------------------
struct TensorLocation {
    uint32_t shard = 0;
    uint64_t offset = 0;
    uint64_t bytes = 0;
};

// ---------------------------------------------------------------------------
// Provider capability record (negotiated, never assumed).
// ---------------------------------------------------------------------------
struct TensorProviderCaps {
    bool positionalRead = false;    // supports read(location, off, dst, n)
    bool zeroCopyLease = false;     // supports acquireLease()
    bool concurrentReaders = true;  // safe for simultaneous read() calls
    bool boundedScratch = true;     // read() uses caller/bounded scratch only
    uint64_t maxRangeBytes = 0;     // 0 = no explicit limit
};

// ---------------------------------------------------------------------------
// TensorProvider — bounded physical access contract.
//   read() must be fail-closed: return false on any range/overflow/short read.
// ---------------------------------------------------------------------------
class TensorProvider {
public:
    virtual ~TensorProvider() = default;

    // Read `bytes` from `location` starting at `relativeOffset` into `dst`.
    virtual bool read(const TensorLocation& location,
                      uint64_t relativeOffset,
                      void* destination,
                      size_t bytes) noexcept = 0;

    // Total payload size of `location`.
    virtual uint64_t size(const TensorLocation& location) const noexcept = 0;

    virtual const TensorProviderCaps& caps() const noexcept = 0;
    virtual const char* name() const noexcept = 0;

    // BOT12 B02: native device-resident acquisition. Backends with native
    // device reconstruction override these; others inherit the explicit
    // unsupported result (no silent host fallback). Host read() is unchanged.
    struct DeviceSpan {
        int lease = -1;
        uint64_t logicalOffset = 0;
        uint32_t decodedBytes = 0;
    };
    virtual bool hasNativeDeviceAcquisition() const noexcept { return false; }
    virtual bool readDeviceSpans(const TensorLocation& location,
                                 uint64_t relativeOffset,
                                 uint64_t bytes,
                                 std::vector<DeviceSpan>& spans) noexcept {
        (void)location; (void)relativeOffset; (void)bytes; (void)spans;
        return false;  // explicit unsupported (strict native must fail closed)
    }
};

// ---------------------------------------------------------------------------
// TensorDescriptor — metadata that no longer requires a resident payload.
// `resident` is valid ONLY when storage == ResidentMapped.
// ---------------------------------------------------------------------------
struct TensorDescriptor {
    std::string name;

    uint32_t type = 0;
    uint32_t dimensions = 0;
    uint64_t shape[4]{};

    TensorStorageMode storage = TensorStorageMode::ProviderBacked;
    TensorLocation location{};

    // Valid ONLY for ResidentMapped.
    const void* resident = nullptr;

    bool residentValid() const noexcept {
        return storage == TensorStorageMode::ResidentMapped &&
               resident != nullptr && location.bytes != 0;
    }

    // Element count from the shape (product of populated dimensions).
    uint64_t elementCount() const noexcept {
        uint64_t n = 1;
        for (uint32_t i = 0; i < dimensions && i < 4; ++i) {
            const uint64_t d = shape[i];
            if (d == 0) return 0;
            if (n > std::numeric_limits<uint64_t>::max() / d) return 0;
            n *= d;
        }
        return n;
    }
};

// ---------------------------------------------------------------------------
// Overflow-safe range arithmetic + validation (fail-closed).
// ---------------------------------------------------------------------------
inline bool rangeAdd(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    if (a > std::numeric_limits<uint64_t>::max() - b) return false;
    out = a + b;
    return true;
}

// Validate that [relativeOffset, relativeOffset+bytes) fits inside `location`
// and that the absolute shard range does not overflow.
inline bool validateRange(const TensorLocation& location,
                          uint64_t relativeOffset,
                          uint64_t bytes,
                          uint64_t shardBytes) noexcept {
    if (bytes == 0) return false;
    if (relativeOffset > location.bytes) return false;
    if (bytes > location.bytes - relativeOffset) return false;

    uint64_t absEnd = 0;
    if (!rangeAdd(location.offset, relativeOffset, absEnd)) return false;
    uint64_t end = 0;
    if (!rangeAdd(absEnd, bytes, end)) return false;
    if (end > shardBytes) return false;
    return true;
}

// Quant-block geometry: blockBytes/blockElems must be non-zero, and both the
// relative offset and length must be block-aligned.
inline bool validateQuantBlockRange(const TensorLocation& location,
                                    uint64_t relativeOffset,
                                    uint64_t bytes,
                                    uint64_t shardBytes,
                                    uint64_t blockBytes,
                                    uint64_t blockElems) noexcept {
    if (blockBytes == 0 || blockElems == 0) return false;
    if (!validateRange(location, relativeOffset, bytes, shardBytes)) return false;
    if ((relativeOffset % blockBytes) != 0) return false;
    if ((bytes % blockBytes) != 0) return false;
    return true;
}

// ---------------------------------------------------------------------------
// MappedTensorProvider — compatibility provider over an existing mapping.
// Preserves ordinary ModelGenie behaviour; `base` aliases the mapped shard.
// ---------------------------------------------------------------------------
class MappedTensorProvider final : public TensorProvider {
public:
    MappedTensorProvider(const uint8_t* base, uint64_t shardBytes,
                         TensorProviderCaps caps = {}) {
        base_ = base;
        shardBytes_ = shardBytes;
        caps_.positionalRead = true;
        caps_.zeroCopyLease = true;
        caps_.concurrentReaders = true;
        caps_.boundedScratch = true;
        if (caps.maxRangeBytes != 0) caps_.maxRangeBytes = caps.maxRangeBytes;
    }

    bool read(const TensorLocation& location, uint64_t relativeOffset,
              void* destination, size_t bytes) noexcept override {
        if (base_ == nullptr || destination == nullptr) return false;
        if (!validateRange(location, relativeOffset, bytes, shardBytes_)) return false;
        uint64_t src = 0;
        if (!rangeAdd(location.offset, relativeOffset, src)) return false;
        std::memcpy(destination, base_ + src, bytes);
        return true;
    }

    uint64_t size(const TensorLocation& location) const noexcept override {
        return location.bytes;
    }

    const TensorProviderCaps& caps() const noexcept override { return caps_; }
    const char* name() const noexcept override { return "mapped-gguf"; }

private:
    const uint8_t* base_ = nullptr;
    uint64_t shardBytes_ = 0;
    TensorProviderCaps caps_{};
};

// ---------------------------------------------------------------------------
// PositionalFileProvider — bounded positional reads, no permanent mapping.
// Each shard is opened per read (thread-safe, bounded resident set).
// ---------------------------------------------------------------------------
class PositionalFileProvider final : public TensorProvider {
public:
    // shardPaths[shard] is the file for TensorLocation::shard.
    explicit PositionalFileProvider(std::vector<std::string> shardPaths) {
        paths_ = std::move(shardPaths);
        caps_.positionalRead = true;
        caps_.zeroCopyLease = false;
        caps_.concurrentReaders = true;
        caps_.boundedScratch = true;
    }

    bool read(const TensorLocation& location, uint64_t relativeOffset,
              void* destination, size_t bytes) noexcept override {
        if (destination == nullptr) return false;
        if (location.shard >= paths_.size()) return false;

        uint64_t shardBytes = 0;
        if (!fileSize(location.shard, shardBytes)) return false;
        if (!validateRange(location, relativeOffset, bytes, shardBytes)) return false;

        uint64_t absolute = 0;
        if (!rangeAdd(location.offset, relativeOffset, absolute)) return false;

        std::FILE* f = std::fopen(paths_[location.shard].c_str(), "rb");
        if (!f) return false;
        bool ok = seekTo(f, absolute);
        if (ok) {
            const size_t got = std::fread(destination, 1, bytes, f);
            ok = (got == bytes);
        }
        std::fclose(f);
        return ok;
    }

    uint64_t size(const TensorLocation& location) const noexcept override {
        return location.bytes;
    }

    const TensorProviderCaps& caps() const noexcept override { return caps_; }
    const char* name() const noexcept override { return "positional-file"; }

private:
    bool fileSize(uint32_t shard, uint64_t& out) noexcept {
        if (shard >= paths_.size()) return false;
        std::FILE* f = std::fopen(paths_[shard].c_str(), "rb");
        if (!f) return false;
        if (std::fseek(f, 0, SEEK_END) != 0) { std::fclose(f); return false; }
        const long sz = std::ftell(f);
        std::fclose(f);
        if (sz < 0) return false;
        out = static_cast<uint64_t>(sz);
        return true;
    }

    static bool seekTo(std::FILE* f, uint64_t absolute) noexcept {
#if defined(_WIN32)
        return _fseeki64(f, static_cast<__int64>(absolute), SEEK_SET) == 0;
#else
        return fseeko(f, static_cast<off_t>(absolute), SEEK_SET) == 0;
#endif
    }

    std::vector<std::string> paths_;
    TensorProviderCaps caps_{};
};

// PhysicalBackendTensorProvider — production bridge from the canonical VWA
// physical backend to the ModelGenie provider contract.  The backend remains
// the owner of package decoding and physical residency; this adapter only
// translates a tensor-relative range into the backend's logical address space.
class PhysicalBackendTensorProvider final : public TensorProvider {
public:
    explicit PhysicalBackendTensorProvider(::Deep2::vwa::IPhysicalBackend& backend)
        : backend_(backend) {
        caps_.positionalRead = true;
        caps_.zeroCopyLease = false;
        caps_.concurrentReaders = true;
        caps_.boundedScratch = true;
    }

    bool read(const TensorLocation& location, uint64_t relativeOffset,
              void* destination, size_t bytes) noexcept override {
        if (!destination || bytes == 0 || relativeOffset > location.bytes ||
            static_cast<uint64_t>(bytes) > location.bytes - relativeOffset)
            return false;
        uint64_t absolute = 0;
        if (!rangeAdd(location.offset, relativeOffset, absolute)) return false;
        uint64_t end = 0;
        if (!rangeAdd(absolute, static_cast<uint64_t>(bytes), end)) return false;
        return backend_.Read(location.shard, absolute,
                             static_cast<uint64_t>(bytes), destination);
    }

    uint64_t size(const TensorLocation& location) const noexcept override {
        return location.bytes;
    }

    const TensorProviderCaps& caps() const noexcept override { return caps_; }
    const char* name() const noexcept override { return "physical-backend"; }

private:
    ::Deep2::vwa::IPhysicalBackend& backend_;
    TensorProviderCaps caps_{};
};

// ---------------------------------------------------------------------------
// BoundedScratchArena — reusable buffer; avoids per-read heap churn.
// ---------------------------------------------------------------------------
class BoundedScratchArena {
public:
    explicit BoundedScratchArena(size_t capacity = 0) { reset(capacity); }

    void reset(size_t capacity) {
        if (capacity > buf_.size()) buf_.resize(capacity);
        used_ = 0;
    }

    bool acquire(size_t bytes, void*& out) noexcept {
        if (bytes > buf_.size()) return false;
        out = buf_.data() + used_;
        used_ += bytes;
        return true;
    }

    void release(size_t bytes) noexcept { used_ -= (bytes < used_) ? bytes : used_; }
    size_t capacity() const noexcept { return buf_.size(); }
    size_t used() const noexcept { return used_; }

private:
    std::vector<uint8_t> buf_;
    size_t used_ = 0;
};

// ---------------------------------------------------------------------------
// Zero-copy lease (optional; providers that support it hand back a pointer).
// ---------------------------------------------------------------------------
struct TensorLease {
    const void* pointer = nullptr;
    uint64_t bytes = 0;
    bool valid() const noexcept { return pointer != nullptr && bytes != 0; }
};

} // namespace Deep2
} // namespace RawrXD
