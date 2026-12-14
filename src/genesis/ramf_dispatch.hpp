#pragma once

#include <cstddef>
#include <cstdint>

namespace rawr::genesis {
enum class RamfDispatchStatus : std::uint32_t {
  ok = 0, null_image = 1, truncated = 2, bad_magic = 3, unsupported = 4
};

extern "C" RamfDispatchStatus Genesis_RamfDispatch(
    const std::byte* image, std::size_t length, std::uint16_t* version_out);
}
