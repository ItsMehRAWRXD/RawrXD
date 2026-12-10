#pragma once

#include <atomic>
#include <cstddef>
#include <utility>

namespace RawrXD::REAP {

class TransientBudget {
    const std::size_t capacity_;
    std::atomic<std::size_t> used_{0};

public:
    class Lease {
        friend class TransientBudget;

        TransientBudget* owner_ = nullptr;
        std::size_t bytes_ = 0;

        Lease(TransientBudget* owner, std::size_t bytes)
            : owner_(owner), bytes_(bytes) {}

    public:
        Lease() = default;
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;

        Lease(Lease&& other) noexcept
            : owner_(std::exchange(other.owner_, nullptr)),
              bytes_(std::exchange(other.bytes_, 0)) {}

        Lease& operator=(Lease&& other) noexcept {
            if (this != &other) {
                reset();
                owner_ = std::exchange(other.owner_, nullptr);
                bytes_ = std::exchange(other.bytes_, 0);
            }
            return *this;
        }

        ~Lease() { reset(); }

        void reset() noexcept {
            if (owner_) {
                owner_->used_.fetch_sub(
                    bytes_, std::memory_order_acq_rel);
                owner_ = nullptr;
                bytes_ = 0;
            }
        }

        explicit operator bool() const noexcept {
            return owner_ != nullptr;
        }

        std::size_t size() const noexcept {
            return bytes_;
        }
    };

    explicit TransientBudget(std::size_t capacity)
        : capacity_(capacity) {}

    Lease acquire(std::size_t bytes) noexcept {
        if (bytes == 0 || bytes > capacity_)
            return {};

        auto current = used_.load(std::memory_order_relaxed);

        while (true) {
            if (current > capacity_ - bytes)
                return {};

            if (used_.compare_exchange_weak(
                    current,
                    current + bytes,
                    std::memory_order_acq_rel,
                    std::memory_order_relaxed))
                return Lease(this, bytes);
        }
    }

    std::size_t used() const noexcept {
        return used_.load(std::memory_order_acquire);
    }

    std::size_t capacity() const noexcept {
        return capacity_;
    }
};

} // namespace RawrXD::REAP