#include "Rambridge.h"

namespace rawrxd::reap {

Rambridge::Mapping Rambridge::map(std::uint64_t logical_address) noexcept {
    const std::uint64_t segment_id = logical_address >> kSegmentShift;
    const std::uint64_t offset     = logical_address & kSegmentMask;

    if (segment_id >= kSegmentCount) {
        return {kInvalidSegment, kInvalidOffset};
    }
    return {static_cast<std::int64_t>(segment_id),
            static_cast<std::int64_t>(offset)};
}

bool Rambridge::in_range(std::uint64_t logical_address) noexcept {
    return logical_address < kLogicalCapacity;
}

std::uint64_t Rambridge::logical_capacity_gib() noexcept {
    return kLogicalCapacity / (1024ULL * 1024ULL * 1024ULL);
}

} // namespace rawrxd::reap
