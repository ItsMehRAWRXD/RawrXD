#pragma once

#include <cstdint>
#include <initializer_list>

#include "ReapCheckedRange.hpp"

namespace rawrxd::reap::native {

struct StorageAccounting {

    uint64_t originalBytes = 0;
    uint64_t payloadBytes = 0;
    uint64_t metadataBytes = 0;
    uint64_t indexBytes = 0;
    uint64_t alignmentBytes = 0;
    uint64_t headerBytes = 0;

    bool total(uint64_t& result) const noexcept
    {
        uint64_t sum = 0;

        for (uint64_t value : {
                payloadBytes,
                metadataBytes,
                indexBytes,
                alignmentBytes,
                headerBytes}) {

            if (!checkedAdd(sum, value, sum))
                return false;
        }

        result = sum;
        return true;
    }

    double reductionPercent() const noexcept
    {
        uint64_t physical = 0;

        if (!originalBytes || !total(physical))
            return 0.0;

        return 100.0 *
            (1.0 - double(physical) /
                   double(originalBytes));
    }

    bool physicallyReduced() const noexcept
    {
        uint64_t physical = 0;

        return originalBytes &&
               total(physical) &&
               physical < originalBytes;
    }
};

}