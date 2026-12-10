#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stop_token>
#include <vector>

#include "ReapScratchOwnership.hpp"

namespace rawrxd::reap::native {

enum class TraverseStatus {
    Complete,
    InvalidGeometry,
    BudgetExceeded,
    AllocationFailed,
    Cancelled,
    ReadFailed,
    ConsumerFailed
};

struct TraverseResult {

    TraverseStatus status =
        TraverseStatus::InvalidGeometry;

    uint64_t bytes = 0;
    uint64_t chunks = 0;
};

template<class ReadRange, class Consumer>
TraverseResult traverseProvider(
    uint64_t tensorBytes,
    uint64_t blockBytes,
    uint64_t chunkLimit,
    ScratchBudget& budget,
    std::stop_token stop,
    ReadRange&& readRange,
    Consumer&& consume)
{
    TraverseResult result;

    if (!tensorBytes ||
        !blockBytes ||
        tensorBytes % blockBytes)
        return result;

    auto capacity = std::min(
        tensorBytes, chunkLimit);

    capacity -= capacity % blockBytes;

    if (!capacity || capacity > SIZE_MAX)
        return result;

    ScratchLease lease(budget, capacity);

    if (!lease) {
        result.status =
            TraverseStatus::BudgetExceeded;
        return result;
    }

    std::vector<std::byte> scratch;

    try {
        scratch.resize(
            static_cast<size_t>(capacity));
    }
    catch (...) {
        result.status =
            TraverseStatus::AllocationFailed;
        return result;
    }

    while (result.bytes < tensorBytes) {

        if (stop.stop_requested()) {
            result.status =
                TraverseStatus::Cancelled;
            return result;
        }

        const auto count = std::min(
            capacity,
            tensorBytes - result.bytes);

        auto view = std::span<std::byte>(
            scratch.data(),
            static_cast<size_t>(count));

        if (!readRange(result.bytes, view)) {
            result.status =
                TraverseStatus::ReadFailed;
            return result;
        }

        if (!consume(
                result.bytes,
                std::span<const std::byte>(view))) {
            result.status =
                TraverseStatus::ConsumerFailed;
            return result;
        }

        result.bytes += count;
        ++result.chunks;
    }

    result.status = TraverseStatus::Complete;
    return result;
}

}