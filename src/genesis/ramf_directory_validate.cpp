#include "ramf_directory_validate.hpp"
#include <array>
#include <limits>

namespace rawr::genesis {
namespace {
constexpr std::uint32_t kMagic = 0x464D4152u;
constexpr std::uint16_t kVersion = 3;
constexpr std::uint32_t kHeader = 64;
constexpr std::uint32_t kStride = 48;
constexpr std::uint16_t kSections = 12;

template<class T> T read(const std::byte* p) {
  T v{};
  for (std::size_t i = 0; i < sizeof(T); ++i)
    v |= T(std::to_integer<unsigned char>(p[i])) << (8 * i);
  return v;
}
bool add_ok(std::uint64_t a, std::uint64_t b, std::uint64_t& out) {
  if (b > std::numeric_limits<std::uint64_t>::max() - a) return false;
  out = a + b; return true;
}
}

RamfDirectoryStatus Genesis_RamfValidateDirectory(const std::byte* image,
                                                    std::size_t length) {
  if (!image) return RamfDirectoryStatus::null_image;
  if (length < kHeader) return RamfDirectoryStatus::truncated;
  if (read<std::uint32_t>(image) != kMagic ||
      read<std::uint16_t>(image + 4) != kVersion ||
      read<std::uint32_t>(image + 8) != kHeader ||
      read<std::uint32_t>(image + 12) != kStride ||
      read<std::uint32_t>(image + 16) != kSections ||
      read<std::uint64_t>(image + 20) != kHeader)
    return RamfDirectoryStatus::bad_header;

  std::uint64_t dir_end = 0;
  const std::uint64_t dir_bytes = std::uint64_t(kSections) * kStride;
  if (!add_ok(kHeader, dir_bytes, dir_end) || dir_end > length)
    return RamfDirectoryStatus::invalid_directory;
  const auto declared = read<std::uint64_t>(image + 28);
  if (declared < dir_end || declared != length)
    return RamfDirectoryStatus::invalid_directory;
  const auto payload = read<std::uint64_t>(image + 44);
  if (payload < dir_end || (payload & 63u) != 0 || payload > declared)
    return RamfDirectoryStatus::invalid_directory;

  std::array<std::uint64_t, kSections> starts{};
  std::array<std::uint64_t, kSections> ends{};
  std::uint32_t seen = 0;
  for (std::uint32_t i = 0; i < kSections; ++i) {
    const auto* d = image + kHeader + std::size_t(i) * kStride;
    const auto id = read<std::uint32_t>(d);
    if (id == 0 || id > kSections) return RamfDirectoryStatus::invalid_identifier;
    const auto bit = std::uint32_t(1u << id);
    if (seen & bit) return RamfDirectoryStatus::duplicate_identifier;
    seen |= bit;
    const auto start = read<std::uint64_t>(d + 8);
    const auto bytes = read<std::uint64_t>(d + 16);
    const auto count = read<std::uint32_t>(d + 24);
    const auto stride = read<std::uint32_t>(d + 28);
    if (bytes == 0) {
      if (count != 0 || stride != 0) return RamfDirectoryStatus::invalid_geometry;
      starts[i] = ends[i] = start;
      continue;
    }
    if ((start & 63u) != 0 || start < payload)
      return RamfDirectoryStatus::invalid_alignment;
    if (count == 0 || stride == 0 ||
        std::uint64_t(count) * stride != bytes)
      return RamfDirectoryStatus::invalid_geometry;
    const std::uint32_t fixed_stride =
        id == 1 ? 32 : id == 3 ? 24 : id == 4 ? 64 : id == 6 ? 16 :
        id == 7 ? 48 : id == 8 ? 64 : id == 9 ? 48 : id == 10 ? 48 :
        id == 11 ? 48 : id == 12 ? 56 : 0;
    if (fixed_stride != 0 && stride != fixed_stride)
      return RamfDirectoryStatus::invalid_geometry;
    std::uint64_t end = 0;
    if (!add_ok(start, bytes, end) || end > declared)
      return RamfDirectoryStatus::out_of_bounds;
    starts[i] = start; ends[i] = end;
  }
  if (seen != 0x1FFEu) return RamfDirectoryStatus::invalid_identifier;
  for (std::uint32_t i = 0; i < kSections; ++i)
    for (std::uint32_t j = i + 1; j < kSections; ++j)
      if (ends[i] > starts[i] && ends[j] > starts[j] &&
          starts[i] < ends[i] && starts[j] < ends[j] &&
          starts[i] < ends[j] && starts[j] < ends[i])
        return RamfDirectoryStatus::overlapping_sections;
  return RamfDirectoryStatus::ok;
}
}
