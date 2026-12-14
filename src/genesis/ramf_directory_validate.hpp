#pragma once
#include <cstddef>
#include <cstdint>

namespace rawr::genesis {
enum class RamfDirectoryStatus : std::uint32_t {
  ok = 0, null_image, truncated, bad_header, invalid_directory,
  invalid_identifier, duplicate_identifier, invalid_geometry,
  invalid_alignment, out_of_bounds, overlapping_sections
};

// Standalone production directory admission. The function is read-only and
// performs all arithmetic in checked unsigned 64-bit form.
extern "C" RamfDirectoryStatus Genesis_RamfValidateDirectory(
    const std::byte* image, std::size_t length);

extern "C" std::uint32_t Genesis_RamfValidateDirectoryNative(
    const std::byte* image, std::size_t length);
}
