#pragma once

#include <cstdint>
#include <tuple>

namespace rawrxd::reap {

// ---------------------------------------------------------------------------
// FG066 Rambridge — 3,200 GiB logical address mapping over 100 × 32 GiB segments
//
// Mirrors rambridge_3200GiB.S:
//   segment_id  = logical_address >> 35          (divide by 32 GiB)
//   offset      = logical_address & 0x7FFFFFFFF  (remainder within segment)
//   Valid:      segment_id in [0, 100)
//   Invalid:    returns (-1, -1)
// ---------------------------------------------------------------------------
class Rambridge {
public:
    static constexpr std::uint64_t kSegmentSize  = 34359738368ULL; // 32 GiB
    static constexpr std::uint64_t kSegmentShift = 35;             // log2(32 GiB)
    static constexpr std::uint64_t kSegmentMask  = kSegmentSize - 1;
    static constexpr std::uint64_t kSegmentCount = 100;            // 100 segments
    static constexpr std::uint64_t kLogicalCapacity = kSegmentSize * kSegmentCount; // 3,200 GiB
    static constexpr std::int64_t  kInvalidSegment = -1;
    static constexpr std::int64_t  kInvalidOffset  = -1;

    using Mapping = std::tuple<std::int64_t, std::int64_t>;

    // Map a logical 64-bit address to (segment_id, offset).
    // Returns (kInvalidSegment, kInvalidOffset) for out-of-range addresses.
    [[nodiscard]] static Mapping map(std::uint64_t logical_address) noexcept;

    // Return true if the address falls within the 3,200 GiB logical capacity.
    [[nodiscard]] static bool in_range(std::uint64_t logical_address) noexcept;

    // Return total logical capacity in GiB.
    [[nodiscard]] static std::uint64_t logical_capacity_gib() noexcept;
};

} // namespace rawrxd::reap
