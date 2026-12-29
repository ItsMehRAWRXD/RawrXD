//=============================================================================
// Deep2TensorLease.hpp — bounded materialization + provider lease seam
//=============================================================================
// Provider-agnostic. Works for the CPU/positional provider today and for a
// future Vulkan/device provider without changing consumers: a caller asks for
// a bounded range, gets either a zero-copy lease (if the provider can grant
// one) or a bounded-scratch materialization, and the working set never exceeds
// the configured budget.
//
// Standard C++20 only. Header-only. No third-party dependencies.
//=============================================================================
#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <vector>
#include <type_traits>
#include <limits>

namespace RawrXD {
namespace Deep2 {

// A lease is a bounded, non-owning view. `pointer` is valid only while the
// lease is held; release() returns the backing resource to its owner.
struct TensorLease {
    const void* pointer = nullptr;
    uint64_t bytes = 0;
    bool valid() const noexcept { return pointer != nullptr && bytes != 0; }
};

// Fixed-budget bump allocator with explicit reclaim. Never grows past budget;
// acquire() is fail-closed when the request would exceed the remaining budget.
class BoundedLeasePool {
public:
    explicit BoundedLeasePool(size_t budget = 0) : buf_(budget) {}

    bool acquire(size_t bytes, void*& out) noexcept {
        if (bytes == 0) { out = nullptr; return false; }
        if (bytes > buf_.size() - used_) return false;  // fail-closed
        out = buf_.data() + used_;
        used_ += bytes;
        return true;
    }

    // Reclaim the most recent `bytes` (LIFO). Non-LIFO frees are ignored by
    // design so the budget accounting stays exact and O(1).
    void release(void* p, size_t bytes) noexcept {
        if (p == nullptr || bytes == 0) return;
        if (buf_.data() + used_ - bytes == p) used_ -= bytes;
    }

    void reset() noexcept { used_ = 0; }
    size_t capacity() const noexcept { return buf_.size(); }
    size_t used() const noexcept { return used_; }
    size_t remaining() const noexcept { return buf_.size() - used_; }

private:
    std::vector<uint8_t> buf_;
    size_t used_ = 0;
};

// A provider that can hand back a zero-copy lease for an already-resident
// range (e.g. a mapped shard or a device-resident block). Optional capability.
class ILeaseProvider {
public:
    virtual ~ILeaseProvider() = default;
    virtual bool tryLease(const void*& outPtr, uint64_t& outBytes) noexcept = 0;
};

// Materialize [relativeOffset, relativeOffset+bytes) of `location` from any
// provider exposing read(location, relativeOffset, dst, bytes) and
// size(location). If the provider is an ILeaseProvider and the whole range is
// resident, a zero-copy lease is returned; otherwise the bytes are copied into
// bounded scratch. Fail-closed on any bounds/budget violation.
template <class Provider>
bool materializeRange(Provider& provider,
                      const auto& location,
                      uint64_t relativeOffset,
                      size_t bytes,
                      BoundedLeasePool& pool,
                      TensorLease& out) noexcept {
    out = TensorLease{};
    if (bytes == 0) return false;
    if (relativeOffset > location.bytes) return false;
    if (static_cast<uint64_t>(bytes) > location.bytes - relativeOffset) return false;

    // Zero-copy fast path when the provider can lease a resident range.
    if constexpr (std::is_base_of_v<ILeaseProvider, Provider>) {
        const void* p = nullptr;
        uint64_t n = 0;
        if (provider.tryLease(p, n) && p && n >= location.bytes) {
            out.pointer = static_cast<const uint8_t*>(p) + relativeOffset;
            out.bytes = bytes;
            return true;
        }
    }

    void* dst = nullptr;
    if (!pool.acquire(bytes, dst)) return false;       // budget exceeded
    if (!provider.read(location, relativeOffset, dst, bytes)) {
        pool.release(dst, bytes);
        return false;
    }
    out.pointer = dst;
    out.bytes = bytes;
    return true;
}

} // namespace Deep2
} // namespace RawrXD