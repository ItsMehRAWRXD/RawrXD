#pragma once

#include <cstdint>
#include <limits>

namespace rawrxd::reap::native {

constexpr bool validRange(
    uint64_t offset,
    uint64_t length,
    uint64_t capacity) noexcept
{
    return offset <= capacity &&
           length <= capacity - offset;
}

constexpr bool checkedAdd(
    uint64_t a,
    uint64_t b,
    uint64_t& result) noexcept
{
    if (b > UINT64_MAX - a)
        return false;

    result = a + b;
    return true;
}

constexpr bool checkedMultiply(
    uint64_t a,
    uint64_t b,
    uint64_t& result) noexcept
{
    if (a && b > UINT64_MAX / a)
        return false;

    result = a * b;
    return true;
}

constexpr bool validAlignment(
    uint64_t offset,
    uint64_t length,
    uint64_t alignment) noexcept
{
    return alignment &&
           offset % alignment == 0 &&
           length % alignment == 0;
}

}