#pragma once
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>

namespace deep2 {

// Reusable owning scratch arena for decode-time temporary buffers.
// It avoids hidden per-token heap churn while keeping ownership obvious.
class DecodeWorkspace {
public:
    void reserve_f32(std::size_t count) {
        if (f32_.capacity() < count) f32_.reserve(count);
    }

    float* resize_f32(std::size_t count) {
        f32_.resize(count);
        return f32_.data();
    }

    float* data() noexcept { return f32_.data(); }
    const float* data() const noexcept { return f32_.data(); }
    std::size_t size() const noexcept { return f32_.size(); }

    void clear_keep_capacity() noexcept {
        f32_.clear();
    }

    std::size_t capacity() const noexcept {
        return f32_.capacity();
    }

private:
    std::vector<float> f32_;
};

} // namespace deep2
