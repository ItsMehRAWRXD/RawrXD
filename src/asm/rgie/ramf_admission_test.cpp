#include "../../genesis/ramf_validate.hpp"
#include "../../genesis/ramf_directory_diag.hpp"
#include <array>
#include <cstddef>
#include <cstdint>

template<class T>
static void put(std::array<std::byte, 1408>& b, std::size_t o, T v) {
  for (std::size_t i = 0; i < sizeof(T); ++i)
    b[o + i] = std::byte((std::uint64_t(v) >> (8 * i)) & 255);
}

static void canonical(std::array<std::byte, 1408>& b) {
  put<std::uint32_t>(b, 0, 0x464D4152);
  put<std::uint16_t>(b, 4, 3);
  put<std::uint32_t>(b, 8, 64);
  put<std::uint32_t>(b, 12, 48);
  put<std::uint16_t>(b, 16, 12);
  put<std::uint64_t>(b, 20, 64);
  put<std::uint64_t>(b, 28, 1408);
  put<std::uint64_t>(b, 44, 640);
  for (std::uint32_t i = 0; i < 12; ++i) {
    const auto o = std::size_t(64 + i * 48);
    put<std::uint32_t>(b, o, i + 1);
    put<std::uint64_t>(b, o + 8, 640 + i * 64);
    put<std::uint64_t>(b, o + 16, 1);
    put<std::uint32_t>(b, o + 0x18, 1);
    put<std::uint32_t>(b, o + 0x1C, 1);
  }
}

static int admit(const std::array<std::byte, 1408>& b) {
  if (rawr::genesis::Genesis_RamfValidateHeader(b.data(), b.size()) !=
      rawr::genesis::RamfHeaderStatus::ok) return 1;
  for (std::uint32_t stage = 0; stage <= 12; ++stage)
    if (Genesis_RamfDirectoryDiag(b.data(), b.size(), stage) != 0)
      return 2 + int(stage);
  return 0;
}

int main() {
  std::array<std::byte, 1408> image{};
  canonical(image);
  if (admit(image) != 0) return 1;

  // Header failure must prevent directory traversal from being admitted.
  put<std::uint16_t>(image, 4, 9);
  if (admit(image) == 0) return 2;
  put<std::uint16_t>(image, 4, 3);

  // Directory failure must be rejected after a valid header.
  put<std::uint32_t>(image, 64 + 48, 1);
  if (admit(image) == 0) return 3;
  return 0;
}
