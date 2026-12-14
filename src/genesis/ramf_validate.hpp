#pragma once
#include <cstddef>
#include <cstdint>
namespace rawr::genesis {
enum class RamfHeaderStatus : std::uint32_t {
  ok=0, null_image=1, truncated=2, bad_magic=3, unsupported_version=4,
  invalid_header=5, invalid_size=6, invalid_geometry=7
};
extern "C" RamfHeaderStatus Genesis_RamfValidateHeader(
    const std::byte* image, std::size_t length);
}
