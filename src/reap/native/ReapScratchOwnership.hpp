#pragma once

#include <atomic>
#include <cstdint>
#include <utility>

namespace rawrxd::reap::native {

class ScratchBudget {

    const uint64_t capacity_;
    std::atomic<uint64_t> used_{0};

public:

    explicit ScratchBudget(uint64_t capacity)
        : capacity_(capacity) {}

    bool acquire(uint64_t bytes) noexcept
    {
        auto current = used_.load();

        for (;;) {

            if (current > capacity_ ||
                bytes > capacity_ - current)
                return false;

            if (used_.compare_exchange_weak(
                    current, current + bytes))
                return true;
        }
    }

    void release(uint64_t bytes) noexcept
    {
        used_.fetch_sub(bytes);
    }

    uint64_t used() const noexcept
    {
        return used_.load();
    }

    uint64_t capacity() const noexcept
    {
        return capacity_;
    }
};

class ScratchLease {

    ScratchBudget* owner_ = nullptr;
    uint64_t bytes_ = 0;

public:

    ScratchLease(
        ScratchBudget& budget,
        uint64_t bytes) noexcept
    {
        if (bytes && budget.acquire(bytes)) {
            owner_ = &budget;
            bytes_ = bytes;
        }
    }

    ScratchLease(const ScratchLease&) = delete;
    ScratchLease& operator=(
        const ScratchLease&) = delete;

    ScratchLease(ScratchLease&& other) noexcept
        : owner_(std::exchange(
              other.owner_, nullptr)),
          bytes_(std::exchange(
              other.bytes_, 0)) {}

    ~ScratchLease()
    {
        if (owner_)
            owner_->release(bytes_);
    }

    explicit operator bool() const noexcept
    {
        return owner_ != nullptr;
    }
};

}