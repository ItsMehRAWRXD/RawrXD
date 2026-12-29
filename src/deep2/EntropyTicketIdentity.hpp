#pragma once
#include <atomic>
#include <cstdint>

namespace RawrXD::EntropyIdentity {
inline int Reserve(std::atomic<uint32_t>& next) noexcept {
    uint32_t value = next.load(std::memory_order_relaxed);
    while (value != 0 && value <= 0x7FFFFFFFu) {
        if (next.compare_exchange_weak(value, value + 1,
                std::memory_order_relaxed, std::memory_order_relaxed))
            return static_cast<int>(value);
    }
    return -1;
}
}
